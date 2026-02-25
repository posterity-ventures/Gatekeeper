package profiles

// Meet returns the most restrictive of two permission levels (min).
func Meet(a, b PermissionLevel) PermissionLevel {
	if a < b {
		return a
	}
	return b
}

// Join returns the least restrictive of two permission levels (max).
func Join(a, b PermissionLevel) PermissionLevel {
	if a > b {
		return a
	}
	return b
}

// CanDelegate returns true if a parent can delegate to a child.
// Delegation is monotonic: child permission must not exceed parent.
func CanDelegate(parent, child PermissionLevel) bool {
	return child <= parent
}

// LevelToDecision maps a PermissionLevel to a policy decision string.
func LevelToDecision(level PermissionLevel) string {
	switch level {
	case Never:
		return "DENY"
	case Restricted:
		return "ASK"
	case Approved:
		return "ALLOW"
	default:
		return "DENY"
	}
}

// DecisionToLevel maps a policy decision string to a PermissionLevel.
func DecisionToLevel(decision string) PermissionLevel {
	switch decision {
	case "ALLOW":
		return Approved
	case "ASK":
		return Restricted
	case "DENY":
		return Never
	default:
		return Never
	}
}
