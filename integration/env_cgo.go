// Package integration runs end-to-end tests against a real CLIProxyAPI host.
// Importing "C" links Go's _cgo_setenv hook into the test binary so t.Setenv
// updates the process C environ visible to dlopen'd c-shared plugins.
package integration

import "C"
