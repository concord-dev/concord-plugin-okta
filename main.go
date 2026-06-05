package main

import (
	"os"

	plugin "github.com/concord-dev/concord/pkg/plugin"
)

func main() {
	plugin.Serve(newCollector(os.Getenv("OKTA_ORG_URL"), os.Getenv("OKTA_API_TOKEN")))
}
