package main

import "os"

func main() {
	target := os.Getenv("TARGET")
	stray(target)
}

func stray(value string) string {
	return value
}
