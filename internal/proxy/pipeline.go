// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"net/http"

	"github.com/Saivineeth147/tollgate/internal/audit"
)

// RequestContext travels with one request through every stage.
type RequestContext struct {
	Agent  string
	Scheme string
	Host   string // normalized
	Port   int
	Method string
	Path   string // cleaned, as the agent sent it
	URL    string // full URL as the server will see it
	Event  *audit.Event
	Used   []string // credentials injectors attached, for the audit log
}

// Injector adds credentials to a request on its way out. The placeholder
// swap is built in. The OAuth broker (short-lived, down-scoped tokens,
// refresh tokens kept here) plugs in as another Injector.
type Injector interface {
	Inject(rc *RequestContext, out *http.Request) (*http.Request, error)
}

// Reasoner is an error that names a short audit reason.
type Reasoner interface{ ReasonCode() string }

// ResponseFilter sees every response before the agent does. Secret
// redaction is built in. The OAuth broker uses a filter to strip refresh
// tokens from token-endpoint responses; the MCP proxy uses one to read
// tool lists.
type ResponseFilter interface {
	Filter(rc *RequestContext, resp *http.Response) error
}

// RequestInspector looks at a request after policy allowed it and may
// refuse it. The MCP proxy plugs in here to apply allow, ask or deny per
// tool call inside JSON-RPC bodies.
type RequestInspector interface {
	Inspect(rc *RequestContext, r *http.Request) (allow bool, reason string, err error)
}

// Approver answers "ask" decisions. Without one, ask means deny.
type Approver interface {
	Approve(ctx context.Context, rc *RequestContext) (bool, error)
}

// Hooks are the extension points. All are optional.
type Hooks struct {
	Injectors  []Injector
	Filters    []ResponseFilter
	Inspectors []RequestInspector
	Approver   Approver
}
