// Command concord-plugin-okta is the Concord Okta collector plugin for protocol v1.
package main

import (
	"os"

	"github.com/concord-dev/concord-plugin-okta/internal/okta"
	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
)

func main() {
	plugin.Serve(okta.New(os.Getenv("OKTA_ORG_URL"), os.Getenv("OKTA_API_TOKEN")))
}
