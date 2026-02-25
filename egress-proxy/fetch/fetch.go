// Package fetch re-exports egress-proxy/internal/fetch for use by the unified binary.
package fetch

import (
	"gatekeeper/egress-proxy/internal/fetch"
	"gatekeeper/egress-proxy/internal/types"
)

type Config = fetch.Config
type Result = fetch.Result
type Error = fetch.Error
type FetchRequest = types.FetchRequest

var Do = fetch.Do
