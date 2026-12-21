// SPDX-License-Identifier: Apache-2.0

package pipeline

// Method names. They repeat the constants of internal/mcp, which this package
// cannot import; a test in internal/proxy compares the two.
const (
	methodInitialize  = "initialize"
	methodDiscover    = "server/discover"
	methodPing        = "ping"
	methodToolsList   = "tools/list"
	methodToolsCall   = "tools/call"
	methodInitialized = "notifications/initialized"
	methodCancelled   = "notifications/cancelled"
)

type routeKey struct {
	method       string
	notification bool
}

// route says which stages run. Stage 1, the audit check, forwarding and the
// recorders run for every route.
type route struct {
	request  bool // stages 2 to 5
	response bool // stage 6
}

// routes is the only list of what the gateway forwards (ADR-005, rule 8). A
// message that is not here is denied after stage 1. A route may skip stages 2 to
// 5 only when its params hold nothing the client wrote.
var routes = map[routeKey]route{
	{methodToolsCall, false}:  {request: true, response: true},
	{methodToolsList, false}:  {request: true, response: true},
	{methodInitialize, false}: {response: true},
	{methodDiscover, false}:   {response: true},
	{methodPing, false}:       {},
	{methodInitialized, true}: {},
	{methodCancelled, true}:   {},
}

// findRoute returns the route of a message. ok is false for a message without
// one; refusal is then the deny.
func findRoute(method string, notification bool) (rt route, refusal Decision, ok bool) {
	if rt, ok := routes[routeKey{method, notification}]; ok {
		return rt, Decision{}, true
	}
	if _, isRequest := routes[routeKey{method, false}]; notification && isRequest {
		return route{}, Deny(ruleNotificationNotAllowed, "this method must be sent as a request"), false
	}
	return route{}, Deny(ruleMethodNotAllowed, "method not allowed"), false
}
