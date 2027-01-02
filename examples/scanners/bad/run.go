// Deliberately unsafe, never built: Semgrep must report dangerous-exec-command.
package main

import (
	"os"
	"os/exec"
)

func main() {
	_ = exec.Command("sh", "-c", os.Args[1]).Run()
}
