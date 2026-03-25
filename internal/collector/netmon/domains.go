package netmon

// Known LLM API provider domains
var llmAPIDomains = map[string]string{
	"api.openai.com":                         "OpenAI",
	"api.anthropic.com":                      "Anthropic",
	"api.github.com":                         "Copilot",
	"copilot-proxy.githubusercontent.com":    "Copilot",
	"api.githubcopilot.com":                  "Copilot",
	"api.together.ai":                        "Together AI",
	"api.together.xyz":                       "Together AI",
	"api.groq.com":                           "Groq",
	"api.mistral.ai":                         "Mistral",
	"api.cohere.com":                         "Cohere",
	"api.cohere.ai":                          "Cohere",
	"generativelanguage.googleapis.com":      "Google Gemini",
	"aiplatform.googleapis.com":              "Google Vertex AI",
	"api.deepseek.com":                       "DeepSeek",
	"api.fireworks.ai":                       "Fireworks AI",
	"api.perplexity.ai":                      "Perplexity",
	"api.replicate.com":                      "Replicate",
	"api-inference.huggingface.co":           "Hugging Face",
	"bedrock-runtime.*.amazonaws.com":        "AWS Bedrock",
	"*.openai.azure.com":                     "Azure OpenAI",
	"api.x.ai":                               "xAI Grok",
	"openrouter.ai":                          "OpenRouter",
	"api.cerebras.ai":                        "Cerebras",
}

// Known local inference ports
var localInferencePorts = map[uint16]string{
	11434: "Ollama",
	1234:  "LM Studio",
	5000:  "text-generation-webui",
	8080:  "llama.cpp server",
	3000:  "LocalAI",
	8000:  "vLLM",
	7860:  "Gradio (ML UI)",
}
