package propose

import "encoding/json"

const optString = `{"type":["string","null"]}`

const stringList = `{"type":"array","items":{"type":"string"}}`

const endpointSchema = `{
  "type":"object",
  "properties":{
    "addresses":` + stringList + `,
    "alias":` + optString + `,
    "ports":` + stringList + `,
    "portAlias":` + optString + `,
    "self":{"type":"boolean"},
    "notAddresses":{"type":"boolean"},
    "notPorts":{"type":"boolean"}
  },
  "required":["addresses","alias","ports","portAlias","self","notAddresses","notPorts"],
  "additionalProperties":false
}`

const aliasSchema = `{
  "type":"object",
  "properties":{
    "ref":{"type":"string"},
    "name":{"type":"string"},
    "type":{"type":"string","enum":["hosts","ports","geoip","asn"]},
    "entries":` + stringList + `,
    "description":{"type":"string"}
  },
  "required":["ref","name","type","entries","description"],
  "additionalProperties":false
}`

const ruleSchema = `{
  "type":"object",
  "properties":{
    "zone":{"type":"string"},
    "destZone":` + optString + `,
    "action":{"type":"string","enum":["accept","drop","reject"]},
    "protocol":{"type":"string","enum":["any","tcp","udp","tcp+udp","icmp"]},
    "source":` + endpointSchema + `,
    "destination":` + endpointSchema + `,
    "schedule":` + optString + `,
    "log":{"type":"boolean"},
    "description":{"type":"string"},
    "placeAfter":` + optString + `
  },
  "required":["zone","destZone","action","protocol","source","destination","schedule","log","description","placeAfter"],
  "additionalProperties":false
}`

const forwardSchema = `{
  "type":"object",
  "properties":{
    "zone":{"type":"string"},
    "protocol":{"type":"string","enum":["tcp","udp","tcp+udp"]},
    "ports":` + stringList + `,
    "target":{"type":"string"},
    "targetPort":` + optString + `,
    "reflection":{"type":"boolean"},
    "description":{"type":"string"}
  },
  "required":["zone","protocol","ports","target","targetPort","reflection","description"],
  "additionalProperties":false
}`

const outboundSchema = `{
  "type":"object",
  "properties":{
    "zone":{"type":"string"},
    "source":` + stringList + `,
    "destination":` + stringList + `,
    "address":` + optString + `,
    "noNat":{"type":"boolean"},
    "description":{"type":"string"}
  },
  "required":["zone","source","destination","address","noNat","description"],
  "additionalProperties":false
}`

// The schema is a constant so property order holds: a strict grammar emits
// properties in the order written here.
const schema = `{
  "type":"object",
  "properties":{
    "items":{
      "type":"array",
      "items":{
        "type":"object",
        "properties":{
          "kind":{"type":"string","enum":["alias","rule","portForward","outboundRule"]},
          "alias":{"anyOf":[{"type":"null"},` + aliasSchema + `]},
          "rule":{"anyOf":[{"type":"null"},` + ruleSchema + `]},
          "portForward":{"anyOf":[{"type":"null"},` + forwardSchema + `]},
          "outboundRule":{"anyOf":[{"type":"null"},` + outboundSchema + `]}
        },
        "required":["kind","alias","rule","portForward","outboundRule"],
        "additionalProperties":false
      }
    },
    "warnings":` + stringList + `,
    "explanation":{"type":"string"}
  },
  "required":["items","warnings","explanation"],
  "additionalProperties":false
}`

// Schema is the JSON Schema the reply must follow, the body of the
// response_format json_schema.
func Schema() json.RawMessage { return json.RawMessage(schema) }
