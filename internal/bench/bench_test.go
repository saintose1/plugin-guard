package bench

import "testing"

func TestCorpus(t *testing.T) {
	counts := map[string]int{}
	for _, c := range cases() {
		counts[c.group]++
	}
	if len(cases()) != 50 || counts["benign"] != 20 || len(counts) != 7 {
		t.Fatal(counts)
	}
	for k, n := range counts {
		if k != "benign" && n != 5 {
			t.Fatal(counts)
		}
	}
	r, err := Run(1)
	if err != nil || r.Detected != 30 || r.FalsePositives != 0 {
		t.Fatal(err, r)
	}
}
