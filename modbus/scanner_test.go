package modbus

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// fakeDevice is a Modbus TCP device: registers answer with their own address,
// bits answer from the bit function.
type fakeDevice struct {
	ln    net.Listener
	mu    sync.Mutex
	reads int
	bit   func(addr, read int) byte
	fail  bool
}

func newFakeDevice(t *testing.T) *fakeDevice {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDevice{ln: ln, bit: func(addr, _ int) byte { return byte(addr % 2) }}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go d.serve(c)
		}
	}()
	return d
}

func (d *fakeDevice) serve(c net.Conn) {
	defer c.Close()
	req := make([]byte, 12)
	for {
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		fn := req[7]
		addr := int(binary.BigEndian.Uint16(req[8:10]))
		count := int(binary.BigEndian.Uint16(req[10:12]))
		d.mu.Lock()
		d.reads++
		read, fail := d.reads, d.fail
		d.mu.Unlock()

		var data []byte
		if fn == 1 || fn == 2 {
			data = make([]byte, (count+7)/8)
			for i := 0; i < count; i++ {
				data[i/8] |= d.bit(addr+i, read) << (i % 8)
			}
		} else {
			for i := 0; i < count; i++ {
				data = binary.BigEndian.AppendUint16(data, uint16(addr+i))
			}
		}
		pdu := append([]byte{fn, byte(len(data))}, data...)
		if fail {
			pdu = []byte{fn | 0x80, 2}
		}
		out := append([]byte{}, req[:4]...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(pdu)+1))
		out = append(append(out, req[6]), pdu...)
		if _, err := c.Write(out); err != nil {
			return
		}
	}
}

func (d *fakeDevice) readCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reads
}

func (d *fakeDevice) request(scanType string, start, end uint16, samples int) ScanRequest {
	return ScanRequest{
		Host: "127.0.0.1", Port: d.ln.Addr().(*net.TCPAddr).Port,
		ScanTypes: []string{scanType}, AddressStart: start, AddressEnd: end,
		Samples: samples, SampleIntervalMs: 1, DelayMs: 1,
	}
}

func scanWithin(t *testing.T, limit time.Duration, req ScanRequest) *ScanResult {
	t.Helper()
	type outcome struct {
		res *ScanResult
		err error
	}
	ch := make(chan outcome, 1)
	go func() {
		res, err := Scan(req)
		ch <- outcome{res, err}
	}()
	select {
	case o := <-ch:
		if o.err != nil {
			t.Fatal(o.err)
		}
		return o.res
	case <-time.After(limit):
		t.Fatalf("scan did not finish within %s", limit)
		return nil
	}
}

func TestScanEndsAtLastAddress(t *testing.T) {
	d := newFakeDevice(t)
	res := scanWithin(t, 3*time.Second, d.request("holding", 65000, 65535, 1))
	if got := d.readCount(); got != 5 {
		t.Errorf("reads = %d, want 5", got)
	}
	if res.Summary.TotalScanned != 536 {
		t.Errorf("total scanned = %d, want 536", res.Summary.TotalScanned)
	}
}

func TestScanCoilsReturnsOneResultPerPoint(t *testing.T) {
	for _, scanType := range []string{"coil", "discrete"} {
		d := newFakeDevice(t)
		res := scanWithin(t, 3*time.Second, d.request(scanType, 0, 31, 1))
		if len(res.Registers) != 32 {
			t.Fatalf("%s: got %d results, want 32", scanType, len(res.Registers))
		}
		for i, r := range res.Registers {
			if int(r.Address) != i || r.RawValues[0] != uint16(i%2) {
				t.Errorf("%s %d: address %d value %d", scanType, i, r.Address, r.RawValues[0])
			}
		}
	}
}

func TestResampleMarksChangingCoilDynamic(t *testing.T) {
	d := newFakeDevice(t)
	// Coil 3 is on in the first read only; every other coil stays off.
	d.bit = func(addr, read int) byte {
		if addr == 3 && read == 1 {
			return 1
		}
		return 0
	}
	res := scanWithin(t, 3*time.Second, d.request("coil", 0, 7, 2))
	if len(res.Registers) != 8 {
		t.Fatalf("got %d results, want 8", len(res.Registers))
	}
	for _, r := range res.Registers {
		if want := r.Address == 3; r.IsDynamic != want {
			t.Errorf("coil %d: dynamic = %v, want %v", r.Address, r.IsDynamic, want)
		}
	}
}
