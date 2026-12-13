package main

import (
	"os"

	"github.com/imsilence/smart-pki-go/internal/cli"
)

var version = "dev"

func main() {
	os.Exit(cli.Execute(version))
}
