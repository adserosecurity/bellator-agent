package hookdaemon

import (
	"encoding/json"
	"sync"
)

// PolicyRule represents a cached enforcement policy for local evaluation.
type PolicyRule struct {
	PolicyID    string          `json:"policy_id"`
	Name        string          `json:"name"`
	RuleType    string          `json:"rule_type"`
	Enforcement string          `json:"enforcement"` // "monitor" or "enforce"
	RuleConfig  json.RawMessage `json:"rule_config"`
	Priority    int             `json:"priority"`
}

// PolicyCache is a thread-safe in-memory cache of enforcement policies.
// It is populated from the backend via the policy stream and used by
// the evaluator for fast local policy decisions.
type PolicyCache struct {
	mu       sync.RWMutex
	policies map[string]*PolicyRule // keyed by policy_id
}

// NewPolicyCache creates a new empty policy cache.
func NewPolicyCache() *PolicyCache {
	return &PolicyCache{
		policies: make(map[string]*PolicyRule),
	}
}

// Set adds or updates a policy in the cache.
func (c *PolicyCache) Set(rule *PolicyRule) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.policies[rule.PolicyID] = rule
}

// Remove deletes a policy from the cache.
func (c *PolicyCache) Remove(policyID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.policies, policyID)
}

// GetEnforcementPolicies returns all policies with enforcement="enforce"
// for the given rule types, sorted by priority.
func (c *PolicyCache) GetEnforcementPolicies(ruleTypes ...string) []*PolicyRule {
	c.mu.RLock()
	defer c.mu.RUnlock()

	typeSet := make(map[string]bool, len(ruleTypes))
	for _, t := range ruleTypes {
		typeSet[t] = true
	}

	var result []*PolicyRule
	for _, p := range c.policies {
		if p.Enforcement != "enforce" {
			continue
		}
		if len(typeSet) > 0 && !typeSet[p.RuleType] {
			continue
		}
		result = append(result, p)
	}

	// Sort by priority (lower = higher priority)
	for i := 1; i < len(result); i++ {
		for j := i; j > 0 && result[j].Priority < result[j-1].Priority; j-- {
			result[j], result[j-1] = result[j-1], result[j]
		}
	}

	return result
}

// All returns all cached policies.
func (c *PolicyCache) All() []*PolicyRule {
	c.mu.RLock()
	defer c.mu.RUnlock()

	result := make([]*PolicyRule, 0, len(c.policies))
	for _, p := range c.policies {
		result = append(result, p)
	}
	return result
}

// Clear removes all policies from the cache.
func (c *PolicyCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.policies = make(map[string]*PolicyRule)
}
