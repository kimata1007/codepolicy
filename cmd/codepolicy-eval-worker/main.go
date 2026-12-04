// Command codepolicy-eval-worker evaluates a single bounded policy request.
// The parent CodePolicy process starts this helper with a memory-limited
// environment and treats every worker failure as ERROR.
package main

import (
	"fmt"
	"os"

	"github.com/kimata1007/codepolicy/internal/evaluator"
)

func main() {
	if err := evaluator.ServeWorker(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
