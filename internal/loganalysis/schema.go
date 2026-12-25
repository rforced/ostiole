package loganalysis

import "encoding/json"

// replySchema is the strict JSON Schema for AI log analysis answers. Following
// ADR-0087 and ADR-0088, it carries no model-assigned severity or priority
// fields; the model orders anomalies and recommendations most important first.
var replySchema = json.RawMessage(`{
  "type": "object",
  "additionalProperties": false,
  "required": ["summary", "anomalies", "trafficSummary", "recommendations", "caveats"],
  "properties": {
    "summary": { "type": "string" },
    "anomalies": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["source", "title", "detail", "evidence"],
        "properties": {
          "source": { "type": "string", "enum": ["firewall", "waf", "requests", "cross-log"] },
          "title": { "type": "string" },
          "detail": { "type": "string" },
          "evidence": { "type": "string" }
        }
      }
    },
    "trafficSummary": {
      "type": "array",
      "items": { "type": "string" }
    },
    "recommendations": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["kind", "ref", "text"],
        "properties": {
          "kind": { "type": "string", "enum": ["rule", "site", "waf", "zone", "interface", "none"] },
          "ref": { "type": "string" },
          "text": { "type": "string" }
        }
      }
    },
    "caveats": {
      "type": "array",
      "items": { "type": "string" }
    }
  }
}`)

// Schema returns the strict JSON Schema for log analysis replies.
func Schema() json.RawMessage { return replySchema }
