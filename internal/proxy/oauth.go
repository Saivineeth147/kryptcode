// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"net/http"

	"github.com/Saivineeth147/kryptcode/internal/oauth"
)

// BrokerInjector connects the OAuth broker to the request pipeline.
type BrokerInjector struct{ Broker *oauth.Broker }

// Inject attaches OAuth access tokens where the agent used a connection placeholder.
func (b BrokerInjector) Inject(rc *RequestContext, out *http.Request) (*http.Request, error) {
	nr, used, err := b.Broker.Inject(&oauth.Request{Agent: rc.Agent, Scheme: rc.Scheme, Host: rc.Host, Port: rc.Port, Method: rc.Method, URL: rc.URL}, out)
	if err != nil {
		return nil, err
	}
	rc.Used = append(rc.Used, used...)
	return nr, nil
}
