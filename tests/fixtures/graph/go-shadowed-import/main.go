package main

import (
	"fmt"
	"os"

	"github.com/acme/util"
)

// Clean comes from github.com/acme/util, which this module does not contain.
// The directory beside this file has a function of the same name, and binding to
// it would invent an edge from a call to third-party code.
func main() {
	fmt.Println(util.Clean(os.Args[1]))
}
