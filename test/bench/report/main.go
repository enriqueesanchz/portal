// Command report draws test/bench's measurements as one HTML page:
//
//	go run ./test/bench/report bench.tsv ... > report.html
//
// Each file holds what test/bench/run.sh records, five fields a line
// (section, scenario, tool, metric, value): the real-world profiles with
// every tool, and the earlier fixed paths and NAT pairs. The page
// (page.html) draws itself from them, embedded as JSON.
package main

import (
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

//go:embed page.html
var page string

func main() {
	bench := [][]string{}
	for _, p := range os.Args[1:] {
		b, err := read(p)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		bench = append(bench, b...)
	}
	// json.Marshal escapes <, > and &: safe inside <script>.
	data, err := json.Marshal(bench)
	if err != nil {
		panic(err)
	}
	out := strings.Replace(page, "__BENCH__", string(data), 1)
	if _, err := io.WriteString(os.Stdout, out); err != nil {
		os.Exit(1)
	}
}

// read returns the lines of a bench file.
func read(path string) ([][]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma, r.LazyQuotes, r.FieldsPerRecord = '\t', true, 5
	recs, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return recs, nil
}
