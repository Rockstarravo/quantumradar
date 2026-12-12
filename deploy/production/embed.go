// Package production holds the Compose file for a production installation,
// which quantumradar setup writes next to the configuration it makes.
package production

import _ "embed"

// Compose is compose.yaml in this directory.
//
//go:embed compose.yaml
var Compose []byte
