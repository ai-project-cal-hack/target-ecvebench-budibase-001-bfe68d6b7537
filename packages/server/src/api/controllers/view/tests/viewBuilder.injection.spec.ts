/**
 * Reproduction for GHSA-rvhr-26g4-p2r8
 * Command injection in CouchDB view map functions via viewBuilder.ts
 *
 * The vulnerable code used raw template-literal interpolation for
 * user-controlled filter.key and filter.value fields:
 *
 *   doc["${filter.key}"] ${TOKEN_MAP[filter.condition]} "${filter.value}"
 *
 * An attacker who controls the filter payload (key, value, or both)
 * can break out of the string context and inject arbitrary JavaScript
 * that CouchDB will execute as part of the view's map function.
 *
 * HOW TO RUN:
 *   cd packages/server && yarn test viewBuilder.injection
 *
 * WHAT TO LOOK FOR:
 *   - "VULNERABLE" tests pass  → proves arbitrary JS lands in the map function
 *   - "PATCHED"    tests pass  → proves the current code escapes inputs safely
 */

// ── Vulnerable (pre-fix) implementation ──────────────────────────────────────
// Extracted from the codebase before commit 531296eb33 ("views security issue").
// Only the parts relevant to the injection are included.

const TOKEN_MAP: Record<string, string> = {
  EQUALS: "===",
  NOT_EQUALS: "!==",
  LT: "<",
  LTE: "<=",
  MT: ">",
  MTE: ">=",
  CONTAINS: "includes",
  AND: "&&",
  OR: "||",
}

interface Filter {
  value?: any
  condition: string
  key: string
  conjunction?: string
}

function vulnerableIsEmptyExpression(key: string) {
  return `(
      doc["${key}"] === undefined ||
      doc["${key}"] === null ||
      doc["${key}"] === "" ||
      (Array.isArray(doc["${key}"]) && doc["${key}"].length === 0)
  )`
}

function vulnerableParseFilterExpression(filters: Filter[]) {
  const expression: string[] = []
  let first = true
  for (const filter of filters) {
    if (!first && filter.conjunction) {
      expression.push(TOKEN_MAP[filter.conjunction])
    }
    if (filter.condition === "CONTAINS") {
      expression.push(
        `doc["${filter.key}"].${TOKEN_MAP[filter.condition]}("${filter.value}")`
      )
    } else if (filter.condition === "EMPTY") {
      expression.push(vulnerableIsEmptyExpression(filter.key))
    } else if (filter.condition === "NOT_EMPTY") {
      expression.push(`!${vulnerableIsEmptyExpression(filter.key)}`)
    } else {
      const value =
        typeof filter.value === "string" ? `"${filter.value}"` : filter.value
      expression.push(
        `doc["${filter.key}"] ${TOKEN_MAP[filter.condition]} ${value}`
      )
    }
    first = false
  }
  return expression.join(" ")
}

function vulnerableBuildMap(
  tableId: string,
  field: string,
  filters: Filter[]
) {
  const parsedFilters = vulnerableParseFilterExpression(filters)
  const filterExpression = parsedFilters ? `&& (${parsedFilters})` : ""
  return `function (doc) {
      if (doc.tableId === "${tableId}" ${filterExpression}) {
        emit(doc["_id"], doc["${field}"]);
      }
    }`
}

// ── Patched implementation (current code) ────────────────────────────────────
import viewTemplate from "../viewBuilder"

// ── Tests ────────────────────────────────────────────────────────────────────

describe("GHSA-rvhr-26g4-p2r8: CouchDB view map function injection", () => {
  describe("VULNERABLE (pre-fix) – proves injection is possible", () => {
    it("injects JS via filter.value in EQUALS condition", () => {
      // The attacker closes the surrounding quotes and injects code.
      const maliciousValue = `"; emit(null, require("child_process").execSync("id")); //`

      const mapFn = vulnerableBuildMap("table1", "score", [
        { key: "name", condition: "EQUALS", value: maliciousValue },
      ])

      // The injected code appears literally in the map function body,
      // meaning CouchDB would execute it.
      expect(mapFn).toContain("require(")
      expect(mapFn).toContain("child_process")
      expect(mapFn).toContain("execSync")

      // Verify the injected code is syntactically reachable:
      // the closing `"` from the attacker ends the value string early.
      expect(mapFn).toContain(
        `doc["name"] === ""; emit(null, require("child_process").execSync("id")); //"`
      )
    })

    it("injects JS via filter.key to break out of doc[...] accessor", () => {
      // The attacker closes the bracket and injects arbitrary code.
      const maliciousKey = `"]; globalThis.pwned = true; doc["x`

      const mapFn = vulnerableBuildMap("table1", "score", [
        { key: maliciousKey, condition: "EQUALS", value: "anything" },
      ])

      expect(mapFn).toContain("globalThis.pwned = true")
    })

    it("injects JS via filter.value in CONTAINS condition", () => {
      const maliciousValue = `"); globalThis.pwned = true; //`

      const mapFn = vulnerableBuildMap("table1", "score", [
        { key: "tags", condition: "CONTAINS", value: maliciousValue },
      ])

      expect(mapFn).toContain("globalThis.pwned = true")
    })

    it("injects JS via tableId parameter", () => {
      const maliciousTableId = `"; while(true){} //`

      const mapFn = vulnerableBuildMap(maliciousTableId, "score", [])

      // The DoS payload lands directly in the map function.
      expect(mapFn).toContain("while(true){}")
    })

    it("injects JS via field parameter in emit()", () => {
      const maliciousField = `"]); require("child_process").execSync("whoami"); emit(doc["x`

      const mapFn = vulnerableBuildMap("table1", maliciousField, [])

      expect(mapFn).toContain("require(")
      expect(mapFn).toContain("whoami")
    })

    it("injects JS via key in EMPTY condition", () => {
      const maliciousKey = `"]) || (globalThis.pwned = true) || (doc["x`

      const mapFn = vulnerableBuildMap("table1", "score", [
        { key: maliciousKey, condition: "EMPTY" },
      ])

      expect(mapFn).toContain("globalThis.pwned = true")
    })
  })

  describe("PATCHED (current code) – proves injection is blocked", () => {
    it("escapes malicious filter.value so injected code is inert", () => {
      const maliciousValue = `"; emit(null, require("child_process").execSync("id")); //`

      const view = viewTemplate({
        field: "score",
        tableId: "table1",
        filters: [
          { key: "name", condition: "EQUALS", value: maliciousValue },
        ],
      })

      // The value is JSON-stringified, so the quotes are escaped and
      // the injected code is treated as a harmless string literal.
      expect(view.map).not.toContain('require("child_process")')
      expect(view.map).toContain("\\\"child_process\\\"")
    })

    it("escapes malicious filter.key so injected code is inert", () => {
      const maliciousKey = `"]; globalThis.pwned = true; doc["x`

      const view = viewTemplate({
        field: "score",
        tableId: "table1",
        filters: [
          { key: maliciousKey, condition: "EQUALS", value: "anything" },
        ],
      })

      // JSON.stringify wraps the key in escaped quotes, so the
      // injected double-quote becomes \" inside doc[...], keeping
      // the payload trapped inside the string literal.
      expect(view.map).toContain('doc["\\\"]; globalThis.pwned = true; doc[\\\"x"]')
      // Evaluate the generated map function to prove the payload does NOT
      // execute — it is trapped inside a string literal by JSON.stringify.
      const factory = new Function("emit", `return (${view.map})`)
      const emitted: unknown[] = []
      const mapFn = factory((...args: unknown[]) => emitted.push(args))
      mapFn({ tableId: "table1" })
      expect((globalThis as any).pwned).toBeUndefined()
    })

    it("rejects unknown conditions instead of silently passing undefined", () => {
      expect(() =>
        viewTemplate({
          field: "score",
          tableId: "table1",
          filters: [
            { key: "name", condition: "EVIL" as any, value: "x" },
          ],
        })
      ).toThrow("Invalid filter condition")
    })

    it("escapes malicious tableId via JSON.stringify", () => {
      const view = viewTemplate({
        field: "score",
        tableId: `"; while(true){} //`,
        filters: [],
      })

      // The tableId is JSON.stringify'd, so the double-quote is escaped
      // and the while(true) payload stays inside the string comparison,
      // never executing as code.
      expect(view.map).toContain('doc.tableId === "\\\"')
      // Evaluate the map function to prove the while(true) payload
      // does NOT execute — it is safely inside a string comparison.
      const factory = new Function("emit", `return (${view.map})`)
      const mapFn = factory(() => {})
      // If the injection worked, this would hang forever.
      // With the fix, it completes instantly.
      mapFn({ tableId: "safe" })
    })
  })
})
