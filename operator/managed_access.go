package operator

import native "github.com/gatework/netops/v2/operator"

// managedAccess records the reviewed side effects and supported resource bounds.
func managedAccess(ops []native.Operation) []native.Operation {
	return native.DeclareAccess(ops, []native.AccessGroup{
		{Effect: "collect", Permission: "collect", Scope: "observation", Names: "refresh"},
		{Effect: "collect", Permission: "collect", Scope: "environment", Names: "cache.import cache.refresh collect health.collect"},
		{Effect: "collect", Permission: "online_read", Scope: "inventory", Names: "lookup.live ap.live auth.live block.list.live client.live conflicts.live find.live health.live rf.live roam.live summary.live"},
		{Effect: "operator_cli", Permission: "operator_cli", Scope: "environment", Names: "cache.prune change.apply settings.import"},
		{Effect: "plan", Permission: "plan", Scope: "environment", Names: "change.plan"},
		{Effect: "read", Permission: "read", Scope: "device_filter", Names: "patrol review coverage redundancy collection.resolve ap.peers risk.summary controller.list controller.get ap.list ap.get ap.check radio.list bss.list config.aps config.services radio.check service.check client.list client.associations client.diagnose auth.sessions assessment.list risk.list risk.compare"},
		{Effect: "read", Permission: "read", Scope: "environment", Names: "current collections members model reproject lookup ap auth block.list cache.status client collect.preview conflicts find health rf roam snapshot.list status summary timeline trend"},
		{Effect: "read", Permission: "sensitive_read", Scope: "environment", Names: "cache.import.preview change.show settings.import.preview settings.show settings.validate snapshot.show"},
		{Effect: "verify", Permission: "verify", Scope: "receipt", Names: "change.verify"},
		{Effect: "watch", Permission: "watch+collect", Scope: "environment", Names: "watch"},
	})
}
