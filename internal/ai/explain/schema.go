package explain

import "encoding/json"

// The kinds of item a point can name, as Point.Kind says them. "none" is a
// point about nothing in particular.
const (
	refNone         = "none"
	refRule         = "rule"
	refPortForward  = "portForward"
	refOutboundRule = "outboundRule"
	refOneToOne     = "oneToOne"
	refAlias        = "alias"
	refZone         = "zone"
)

// The schema is a constant so property order holds: a strict grammar emits
// properties in the order written here.
const schema = `{
  "type":"object",
  "properties":{
    "summary":{"type":"string"},
    "points":{
      "type":"array",
      "items":{
        "type":"object",
        "properties":{
          "kind":{"type":"string","enum":["none","rule","portForward","outboundRule","oneToOne","alias","zone"]},
          "ref":{"type":"string"},
          "text":{"type":"string"}
        },
        "required":["kind","ref","text"],
        "additionalProperties":false
      }
    },
    "caveats":{"type":"array","items":{"type":"string"}},
    "suggestions":{
      "type":"array",
      "items":{
        "type":"object",
        "properties":{
          "kind":{"type":"string","enum":["none","rule","portForward","outboundRule","oneToOne","alias","zone"]},
          "ref":{"type":"string"},
          "text":{"type":"string"}
        },
        "required":["kind","ref","text"],
        "additionalProperties":false
      }
    }
  },
  "required":["summary","points","caveats","suggestions"],
  "additionalProperties":false
}`

// Schema is the JSON Schema the reply of a kind must follow, the body of the
// response_format json_schema. It has no field for a risk, a verdict, a
// severity or a fix: the model explains, and code decides. Suggestions are the
// model's own opinion in the shape of points (ADR-0088).
func Schema(_ Kind) json.RawMessage { return json.RawMessage(schema) }
