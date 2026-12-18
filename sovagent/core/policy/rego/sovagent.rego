# SovAgent generic policy evaluator for Open Policy Agent.
#
# This program does not hard-code any rules. The PolicyEngine pushes the
# validated YAML policies to data.sovagent_config.policies and a fingerprint
# of them to data.sovagent_config.revision; this file decides which rules
# match. Detection runs in the engine (Python): input.detected_types lists
# the entity types found and input.domain_secrets the classifier scores.
# The engine then picks the strictest action and does any sanitization.
#
# The decision includes the revision so the engine can tell when OPA has
# lost or has stale policies (e.g. after a restart) and re-sync instead of
# trusting an empty answer.
#
# Run:   opa run --server sovagent/core/policy/rego/sovagent.rego
#        (optional: the engine uploads this file itself if OPA lacks it)
# Query: POST /v1/data/sovagent/policy/decision  {"input": {...}}
#
# Paths in input.paths and patterns in restricted_paths arrive normalized
# and lowercased from the engine.

package sovagent.policy

import rego.v1

levels := {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "RESTRICTED": 3}

default revision := null

revision := data.sovagent_config.revision

decision := {"revision": revision, "triggered": triggered}

triggered contains match if {
	some policy_id, policy in data.sovagent_config.policies
	some rule in policy.rules
	input.content_type in rule.applies_to
	role_applies(rule)
	predicate_matches(rule)
	match := {
		"policy_id": policy_id,
		"rule_id": rule.id,
		"predicate": rule.predicate,
		"action": rule.action,
		"pii_types": rule.pii_types,
	}
}

role_applies(rule) if count(rule.applicable_roles) == 0

role_applies(rule) if input.context.user_role in rule.applicable_roles

predicate_matches(rule) if {
	rule.predicate == "contains_pii"
	some pii_type in rule.pii_types
	pii_type in input.detected_types
}

predicate_matches(rule) if {
	rule.predicate == "contains_domain_secret"
	some category in rule.categories
	input.domain_secrets[category] >= rule.threshold
}

predicate_matches(rule) if {
	rule.predicate == "classification_above"
	levels[input.context.data_classification] > levels[rule.min_classification]
}

predicate_matches(rule) if {
	rule.predicate == "path_restricted"
	some path in input.paths
	some pattern in rule.restricted_paths
	glob.match(pattern, null, path)
}

predicate_matches(rule) if {
	rule.predicate == "role_not_allowed"
	input.context.user_role in rule.forbidden_roles
}

predicate_matches(rule) if {
	rule.predicate == "tool_restricted"
	is_string(input.tool_name)
	some pattern in rule.tools
	glob.match(pattern, null, input.tool_name)
}

predicate_matches(rule) if {
	rule.predicate == "model_not_authorized"
	is_string(input.target_model)
	not model_allowed(rule)
}

model_allowed(rule) if {
	some pattern in rule.allowed_models
	glob.match(pattern, null, input.target_model)
}

predicate_matches(rule) if {
	rule.predicate == "out_of_jurisdiction"
	is_string(input.target_region)
	not input.target_region in rule.allowed_regions
}
