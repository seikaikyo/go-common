package modbus

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestScanContextStopsWhenCancelled(t *testing.T) {
	d := newFakeDevice(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	req := d.request("holding", 0, 65535, 1)
	req.BatchSize = 1
	start := time.Now()
	_, err := ScanContext(ctx, req)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("stopped after %s", d)
	}
}

func TestScanCountsFailedBatches(t *testing.T) {
	d := newFakeDevice(t)
	d.fail = true
	res := scanWithin(t, 3*time.Second, d.request("holding", 0, 249, 1))
	if res.Summary.FailedBatches != 2 || res.Summary.Responsive != 0 {
		t.Errorf("failed batches = %d, responsive = %d; want 2, 0", res.Summary.FailedBatches, res.Summary.Responsive)
	}
}

func TestScanCapsBatchSize(t *testing.T) {
	d := newFakeDevice(t)
	req := d.request("holding", 0, 249, 1)
	req.BatchSize = 60000
	scanWithin(t, 3*time.Second, req)
	if got := d.readCount(); got != 2 {
		t.Errorf("reads = %d, want 2", got)
	}
}
