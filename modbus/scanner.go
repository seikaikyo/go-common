// Package modbus provides Modbus TCP/RTU register scanning and type inference.
//
// Extracted from go-modbus-scanner, which is now merged into go-edge-gateway.
// Used by go-edge-gateway (internal/scan) for device discovery.
package modbus

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/goburrow/modbus"
)

// ScanRequest is the input for a scan job.
type ScanRequest struct {
	// Connection mode: "tcp" (default) or "rtu"
	Mode string `json:"mode"`

	// TCP mode fields
	Host string `json:"host"`
	Port int    `json:"port"`

	// RTU mode fields
	SerialPort string `json:"serial_port"`
	BaudRate   int    `json:"baud_rate"`
	DataBits   int    `json:"data_bits"`
	StopBits   int    `json:"stop_bits"`
	Parity     string `json:"parity"` // "N", "E", "O"

	// Common fields
	UnitID           uint8    `json:"unit_id"`
	ScanTypes        []string `json:"scan_types"` // holding, input, coil, discrete
	AddressStart     uint16   `json:"address_start"`
	AddressEnd       uint16   `json:"address_end"`
	BatchSize        uint16   `json:"batch_size"`
	Samples          int      `json:"samples"` // multi-sample count
	SampleIntervalMs int      `json:"sample_interval_ms"`
	TimeoutMs        int      `json:"timeout_ms"`
	DelayMs          int      `json:"delay_ms"` // delay between batches
}

// ApplyDefaults fills zero-value fields with sensible defaults.
func (r *ScanRequest) ApplyDefaults() {
	if r.Mode == "" {
		r.Mode = "tcp"
	}
	if r.Port == 0 {
		r.Port = 502
	}
	if r.BaudRate == 0 {
		r.BaudRate = 9600
	}
	if r.DataBits == 0 {
		r.DataBits = 8
	}
	if r.StopBits == 0 {
		r.StopBits = 1
	}
	if r.Parity == "" {
		r.Parity = "N"
	}
	if r.UnitID == 0 {
		r.UnitID = 1
	}
	if len(r.ScanTypes) == 0 {
		r.ScanTypes = []string{"holding"}
	}
	if r.AddressEnd == 0 {
		r.AddressEnd = 9999
	}
	if r.BatchSize == 0 {
		r.BatchSize = 125
	}
	if r.Samples == 0 {
		r.Samples = 3
	}
	if r.SampleIntervalMs == 0 {
		r.SampleIntervalMs = 1000
	}
	if r.TimeoutMs == 0 {
		r.TimeoutMs = 500
	}
	if r.DelayMs == 0 {
		r.DelayMs = 10
	}
}

// RawRegister holds the raw scan result for one address.
type RawRegister struct {
	Address   uint16   `json:"address"`
	Type      string   `json:"type"` // holding, input, coil, discrete
	RawValues []uint16 `json:"raw_values"`
}

// ScanResult is the output of a complete scan.
type ScanResult struct {
	Device     string             `json:"device"`
	UnitID     uint8              `json:"unit_id"`
	DurationMs int64              `json:"scan_duration_ms"`
	Summary    ScanSummary        `json:"summary"`
	Registers  []AnalyzedRegister `json:"registers"`
}

// ScanSummary holds aggregate scan statistics.
type ScanSummary struct {
	TotalScanned int `json:"total_scanned"`
	Responsive   int `json:"responsive"`
	Dynamic      int `json:"dynamic"`
	Static       int `json:"static"`
	// FailedBatches counts reads that returned an error, so a device that
	// answers nothing can be told apart from a dropped connection.
	FailedBatches int `json:"failed_batches"`
}

// ClientConn wraps a modbus.Client with its closer and device label.
type ClientConn struct {
	Client modbus.Client
	Close  func()
	Device string
}

// NewClient creates a Modbus client (TCP or RTU) based on the request mode.
func NewClient(req ScanRequest) (*ClientConn, error) {
	switch req.Mode {
	case "rtu":
		if req.SerialPort == "" {
			return nil, fmt.Errorf("serial_port is required for RTU mode")
		}
		handler := modbus.NewRTUClientHandler(req.SerialPort)
		handler.BaudRate = req.BaudRate
		handler.DataBits = req.DataBits
		handler.StopBits = req.StopBits
		handler.Parity = req.Parity
		handler.SlaveId = req.UnitID
		handler.Timeout = time.Duration(req.TimeoutMs) * time.Millisecond

		if err := handler.Connect(); err != nil {
			return nil, fmt.Errorf("connect serial %s: %w", req.SerialPort, err)
		}
		return &ClientConn{
			Client: modbus.NewClient(handler),
			Close:  func() { handler.Close() },
			Device: fmt.Sprintf("rtu:%s@%d", req.SerialPort, req.BaudRate),
		}, nil

	default: // tcp
		addr := fmt.Sprintf("%s:%d", req.Host, req.Port)
		handler := modbus.NewTCPClientHandler(addr)
		handler.Timeout = time.Duration(req.TimeoutMs) * time.Millisecond
		handler.SlaveId = req.UnitID

		if err := handler.Connect(); err != nil {
			return nil, fmt.Errorf("connect %s: %w", addr, err)
		}
		return &ClientConn{
			Client: modbus.NewClient(handler),
			Close:  func() { handler.Close() },
			Device: addr,
		}, nil
	}
}

// Scan runs a full scan against a Modbus device (TCP or RTU).
func Scan(req ScanRequest) (*ScanResult, error) {
	return ScanContext(context.Background(), req)
}

// ScanContext is Scan with a context that can stop it between reads.
func ScanContext(ctx context.Context, req ScanRequest) (*ScanResult, error) {
	req.ApplyDefaults()
	start := time.Now()

	conn, err := NewClient(req)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	client := conn.Client

	var allRaw []RawRegister
	totalScanned, failedBatches := 0, 0

	for _, scanType := range req.ScanTypes {
		raws, scanned, failed, err := scanRegisters(ctx, client, scanType, req.AddressStart, req.AddressEnd, req.BatchSize, req.DelayMs)
		if err != nil {
			return nil, err
		}
		allRaw = append(allRaw, raws...)
		totalScanned += scanned
		failedBatches += failed
		slog.Info("scan phase complete",
			"type", scanType,
			"responsive", len(raws),
			"scanned", scanned,
			"failed_batches", failed,
		)
	}

	if req.Samples > 1 && len(allRaw) > 0 {
		for s := 1; s < req.Samples; s++ {
			if err := sleep(ctx, req.SampleIntervalMs); err != nil {
				return nil, err
			}
			if err := resample(ctx, client, allRaw, req.DelayMs); err != nil {
				return nil, err
			}
			slog.Info("resample complete", "sample", s+1, "of", req.Samples)
		}
	}

	analyzed := Analyze(allRaw)

	dynamic := 0
	static := 0
	for _, a := range analyzed {
		if a.IsDynamic {
			dynamic++
		} else {
			static++
		}
	}

	return &ScanResult{
		Device:     conn.Device,
		UnitID:     req.UnitID,
		DurationMs: time.Since(start).Milliseconds(),
		Summary: ScanSummary{
			TotalScanned:  totalScanned,
			Responsive:    len(analyzed),
			Dynamic:       dynamic,
			Static:        static,
			FailedBatches: failedBatches,
		},
		Registers: analyzed,
	}, nil
}

// Largest reads the Modbus application protocol allows per request.
const (
	maxRegistersPerRead = 125
	maxBitsPerRead      = 2000
)

func isBitType(regType string) bool {
	return regType == "coil" || regType == "discrete"
}

// decode turns a read response into one value per point.
func decode(regType string, data []byte, count int) []uint16 {
	values := BytesToUint16(data)
	if isBitType(regType) {
		values = BitsToUint16(data, count)
	}
	return values[:min(len(values), count)]
}

func sleep(ctx context.Context, ms int) error {
	if ms <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(time.Duration(ms) * time.Millisecond)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func scanRegisters(ctx context.Context, client modbus.Client, regType string, start, end, batchSize uint16, delayMs int) (results []RawRegister, scanned, failed int, err error) {
	batch := min(int(batchSize), maxRegistersPerRead)
	if isBitType(regType) {
		batch = min(int(batchSize), maxBitsPerRead)
	}

	// int, not uint16: a scan ending at 65535 would wrap back to 0.
	for addr := int(start); addr <= int(end); addr += batch {
		count := min(batch, int(end)-addr+1)

		data, readErr := ReadBatch(client, regType, uint16(addr), uint16(count))
		scanned += count
		if readErr != nil {
			failed++
		} else {
			for i, v := range decode(regType, data, count) {
				results = append(results, RawRegister{
					Address:   uint16(addr + i),
					Type:      regType,
					RawValues: []uint16{v},
				})
			}
		}

		if err := sleep(ctx, delayMs); err != nil {
			return nil, scanned, failed, err
		}
	}

	return results, scanned, failed, nil
}

func resample(ctx context.Context, client modbus.Client, registers []RawRegister, delayMs int) error {
	for i := range registers {
		if err := ctx.Err(); err != nil {
			return err
		}
		reg := &registers[i]
		data, err := ReadBatch(client, reg.Type, reg.Address, 1)
		if err == nil {
			reg.RawValues = append(reg.RawValues, decode(reg.Type, data, 1)...)
		}
		if i%50 == 49 {
			if err := sleep(ctx, delayMs); err != nil {
				return err
			}
		}
	}
	return nil
}

// ReadBatch reads a batch of registers by type.
func ReadBatch(client modbus.Client, regType string, addr, count uint16) ([]byte, error) {
	switch regType {
	case "holding":
		return client.ReadHoldingRegisters(addr, count)
	case "input":
		return client.ReadInputRegisters(addr, count)
	case "coil":
		return client.ReadCoils(addr, count)
	case "discrete":
		return client.ReadDiscreteInputs(addr, count)
	default:
		return nil, fmt.Errorf("unknown register type: %s", regType)
	}
}

// BytesToUint16 converts raw bytes to uint16 slice (big-endian).
func BytesToUint16(data []byte) []uint16 {
	n := len(data) / 2
	values := make([]uint16, n)
	for i := 0; i < n; i++ {
		values[i] = binary.BigEndian.Uint16(data[i*2 : i*2+2])
	}
	return values
}

// BitsToUint16 unpacks a coil or discrete input response, lowest bit first,
// into one 0 or 1 per point.
func BitsToUint16(data []byte, count int) []uint16 {
	values := make([]uint16, min(count, len(data)*8))
	for i := range values {
		values[i] = uint16(data[i/8] >> (i % 8) & 1)
	}
	return values
}

// Float32FromPair converts two consecutive uint16 registers to float32 (big-endian).
func Float32FromPair(hi, lo uint16) float32 {
	bits := uint32(hi)<<16 | uint32(lo)
	return math.Float32frombits(bits)
}

// ListSerialPorts returns available serial port paths for the current OS.
func ListSerialPorts() []string {
	var patterns []string
	switch runtime.GOOS {
	case "darwin":
		patterns = []string{"/dev/cu.usb*", "/dev/cu.wchusbserial*", "/dev/tty.usb*", "/dev/tty.wchusbserial*"}
	case "linux":
		patterns = []string{"/dev/ttyUSB*", "/dev/ttyACM*", "/dev/ttyS*"}
	default:
		patterns = []string{}
	}

	var ports []string
	seen := make(map[string]bool)
	for _, p := range patterns {
		matches, _ := filepath.Glob(p)
		for _, m := range matches {
			if !seen[m] {
				seen[m] = true
				ports = append(ports, m)
			}
		}
	}

	if runtime.GOOS == "linux" {
		var filtered []string
		for _, p := range ports {
			if strings.HasPrefix(p, "/dev/ttyS") {
				if info, err := os.Stat(p); err == nil && info.Mode()&os.ModeCharDevice != 0 {
					filtered = append(filtered, p)
				}
			} else {
				filtered = append(filtered, p)
			}
		}
		ports = filtered
	}

	if ports == nil {
		ports = []string{}
	}
	return ports
}
