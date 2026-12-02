package registry

// Categories group the services by kind, so the user can pick whole kinds in
// "What to check". Custom groups fall into "own".
var Categories = []string{"ai", "dev", "social", "work", "media", "infra", "direct", "own"}

// groupCategory maps the built-in group IDs to a category.
var groupCategory = map[string]string{
	"openai": "ai", "anthropic": "ai", "gemini": "ai", "copilot": "ai", "perplexity": "ai", "cursor": "ai", "xai": "ai",
	"github": "dev", "docker": "dev", "npm": "dev", "python": "dev", "huggingface": "dev",
	"telegram": "social", "discord": "social", "whatsapp": "social", "meta": "social", "x": "social", "linkedin": "social",
	"google": "work", "gdrive": "work", "microsoft": "work", "autodesk": "work", "notion": "work", "figma": "work", "zoom": "work",
	"youtube": "media", "spotify": "media", "netflix": "media",
	"cloudflare": "infra",
	"ru-direct":  "direct", "cn-direct": "direct", "ir-direct": "direct",
}

// CategoryOf returns the category of a group ("own" for custom groups).
func CategoryOf(groupID string) string {
	if c, ok := groupCategory[groupID]; ok {
		return c
	}
	return "own"
}

// retiredIDs are built-in endpoints removed in later versions; they are
// dropped from a saved registry so they do not stay as orphans.
var retiredIDs = map[string]bool{
	"autodesk-fusionapi": true, // fusionapi.autodesk.com no longer resolves (6.1)
}
