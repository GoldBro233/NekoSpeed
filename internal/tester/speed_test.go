package tester

import "testing"

func TestSteadyAvg(t *testing.T) {
	tests := []struct {
		name        string
		samples     []float64
		wantAvg     float64
		wantSkipped int
	}{
		{"跳过起步两秒", []float64{1, 3, 10, 10, 10, 10}, 10, 2},
		{"样本太少不跳过", []float64{2, 4, 6, 8}, 5, 0},
		{"无样本", nil, 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			avg, skipped := steadyAvg(tc.samples)
			if avg != tc.wantAvg || skipped != tc.wantSkipped {
				t.Fatalf("steadyAvg(%v) = %v, %d; want %v, %d", tc.samples, avg, skipped, tc.wantAvg, tc.wantSkipped)
			}
		})
	}
}
