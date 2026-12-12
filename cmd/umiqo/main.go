package main

import (
	"flag"
	"log"
	"os"

	"github.com/UQOne/UMIQO/pkg/config"
	"github.com/UQOne/UMIQO/pkg/node/daemon"
)

func main() {
	cfg, err := config.Parse(flag.CommandLine, os.Args[1:])
	if err != nil {
		log.Fatal(err)
	}
	if err := daemon.Run(cfg); err != nil {
		log.Fatal(err)
	}
}
