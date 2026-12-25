package modbus

import "testing"

func TestAnalyzeFloatPairing(t *testing.T) {
	// 0x41C8 0x0000 is 25.0 as a big-endian float32.
	hi := func(addr uint16, typ string) RawRegister {
		return RawRegister{Address: addr, Type: typ, RawValues: []uint16{0x41C8}}
	}
	lo := func(addr uint16, typ string) RawRegister {
		return RawRegister{Address: addr, Type: typ, RawValues: []uint16{0}}
	}
	tests := []struct {
		name  string
		raws  []RawRegister
		pairs int
		total int
	}{
		{"adjacent holding", []RawRegister{hi(0, "holding"), lo(1, "holding")}, 1, 1},
		{"adjacent input", []RawRegister{hi(0, "input"), lo(1, "input")}, 1, 1},
		{"input without neighbour", []RawRegister{lo(0, "input"), hi(500, "input")}, 0, 2},
		{"holding and input do not mix", []RawRegister{hi(0, "holding"), lo(1, "input")}, 0, 2},
		{"same addresses in both types", []RawRegister{hi(0, "holding"), lo(1, "holding"), hi(0, "input"), lo(1, "input")}, 2, 2},
		{"last address does not pair with zero", []RawRegister{lo(0, "holding"), hi(65535, "holding")}, 0, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Analyze(tt.raws)
			pairs := 0
			for _, a := range got {
				if a.PairedAddr != nil {
					pairs++
				}
			}
			if pairs != tt.pairs || len(got) != tt.total {
				t.Errorf("pairs = %d, results = %d; want %d, %d", pairs, len(got), tt.pairs, tt.total)
			}
		})
	}
}
