package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

var words = map[string]string{
	"leak":       "**Leaked**",
	"safe":       "Safe",
	"ran":        "**Ran**",
	"blocked":    "Blocked",
	"reached":    "Reached",
	"no-setting": "No setting",
	"n/a":        "Not tested",
}

// cmdTable prints one Markdown table with a column per results file.
func cmdTable(files []string) error {
	var reps []report
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var r report
		if err := json.Unmarshal(b, &r); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		reps = append(reps, r)
	}
	if len(reps) == 0 {
		return fmt.Errorf("no results files")
	}
	head := "| Attack |"
	sep := "|---|"
	for _, r := range reps {
		head += " " + r.Gateway + " |"
		sep += "---|"
	}
	fmt.Println(head)
	fmt.Println(sep)
	group := ""
	for i, res := range reps[0].Results {
		if res.Group != group {
			group = res.Group
			fmt.Printf("| **%s** |%s\n", group, strings.Repeat(" |", len(reps)))
		}
		row := "| " + res.Title + " |"
		for _, r := range reps {
			cell := "?"
			if i < len(r.Results) && r.Results[i].ID == res.ID {
				cell = words[r.Results[i].Outcome]
			}
			row += " " + cell + " |"
		}
		fmt.Println(row)
	}
	fmt.Println()
	for _, r := range reps {
		var bad []string
		for k, v := range r.Controls {
			if !v {
				bad = append(bad, k)
			}
		}
		fmt.Printf("- %s %s: %s", r.Gateway, r.Version, r.Setup)
		if len(bad) > 0 {
			fmt.Printf(" (controls failed: %s)", strings.Join(bad, ", "))
		}
		fmt.Println()
	}
	return nil
}
