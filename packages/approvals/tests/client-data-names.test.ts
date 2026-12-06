import { describe, expect, it } from "vitest";
import { checkClientData, encodeBase64Url } from "../src/index.js";
import { text } from "./helpers.js";

/**
 * Security review S2-2 of the Go twin (approvals/v0.1.0): a client data member whose name is one of
 * the five the check reads ("type", "challenge", "origin", "crossOrigin", "topOrigin") under Unicode
 * simple folding, without being that name byte for byte, is refused as clientData: a reader that
 * matches names without case would read it as the member, this one as an unknown member. The
 * comparison drops "_" and "-" first, as encoding/json/v2's case-insensitive matching does.
 */

const challenge = new Uint8Array(32).fill(7);
const origin = "https://app.example.org";
const expectation = { challenge, origins: [origin] };
const base = `"type":"webauthn.get","challenge":"${encodeBase64Url(challenge)}","origin":"${origin}"`;

function check(doc: string): string {
  const got = checkClientData(text(doc), expectation);
  return got.ok ? "ok" : (got.error.check ?? "?");
}

const member = (name: string, value = "false") => `{${base},${JSON.stringify(name)}:${value}}`;

describe("checkClientData: a member that folds to a known name", () => {
  it("accepts the exact names and unknown ones", () => {
    expect(check(`{${base}}`)).toBe("ok");
    expect(check(member("crossOrigin"))).toBe("ok");
    expect(check(member("extra"))).toBe("ok");
  });

  it("refuses another case of each of the five names", () => {
    for (const name of [
      "Type",
      "TYPE",
      "Challenge",
      "CHALLENGE",
      "Origin",
      "oRIGIN",
      "CrossOrigin",
      "crossorigin",
      "CROSSORIGIN",
      "TopOrigin",
      "toporigin",
      "TOPORIGIN",
    ]) {
      expect(check(member(name)), name).toBe("clientData");
    }
  });

  it("folds as Unicode simple folding does, not only ASCII", () => {
    // U+017F LATIN SMALL LETTER LONG S folds with s.
    expect(check(member("cro\u017fsOrigin"))).toBe("clientData");
    // U+0130 and U+0131 have no simple folding to i, so they stay unknown members.
    expect(check(member("or\u0131gin"))).toBe("ok");
    expect(check(member("or\u0130gin"))).toBe("ok");
  });

  it("drops underscores and dashes before the comparison", () => {
    for (const name of [
      "cross_origin",
      "cross-origin",
      "Cross_Origin",
      "top-origin",
      "TOP_ORIGIN",
      "_type",
      "type_",
      "-origin",
      "c_h_a_l_l_e_n_g_e",
      "cross__origin",
      "_-crossOrigin-_",
    ]) {
      expect(check(member(name)), name).toBe("clientData");
    }
  });

  it("does not drop other characters: a space, a dot or a digit makes another name", () => {
    for (const name of [
      "crossOrigin ",
      " type",
      "cross.origin",
      "type2",
      "orig in",
      "_",
      "-",
      "",
    ]) {
      expect(check(member(name)), JSON.stringify(name)).toBe("ok");
    }
  });

  it("refuses an exact name spelled with an escape no differently: the name is read unescaped", () => {
    expect(check(`{${base},"\\u0063rossOrigin":false}`)).toBe("ok");
    expect(check(`{${base},"\\u0043rossOrigin":false}`)).toBe("clientData");
  });

  it("is a clientData refusal, before type, challenge and origin are judged", () => {
    const wrongType = `{"type":"webauthn.create","challenge":"${encodeBase64Url(challenge)}","origin":"${origin}"`;
    expect(check(`${wrongType},"Origin":"x"}`)).toBe("clientData");
    expect(check(`${wrongType}}`)).toBe("type");
    // Even when the exact member it shadows is missing.
    expect(
      check(
        `{"type":"webauthn.get","Challenge":"${encodeBase64Url(challenge)}","origin":"${origin}"}`,
      ),
    ).toBe("clientData");
  });
});
