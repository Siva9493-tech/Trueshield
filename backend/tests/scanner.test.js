const test = require("node:test");
const assert = require("node:assert/strict");
const { analyzeText } = require("../services/riskEngine");
const { inspectUrl } = require("../services/urlScanner");
const { inspectFile, analyzeApkContents, magicType } = require("../services/fileScanner");
const controller = require("../controllers/scanController");

const fakeRes = () => { const r = { code: 200 }; r.status = (c) => { r.code = c; return r; }; r.json = (b) => { r.body = b; return r; }; return r; };

test("text: obvious phishing SMS is UNSAFE", () => {
  const r = analyzeText("URGENT: your bank account is blocked. Share OTP immediately: http://bit.ly/x", "sms");
  assert.equal(r.verdict, "UNSAFE");
});
test("text: normal message is SAFE", () => assert.equal(analyzeText("Lunch at 1pm tomorrow?", "sms").verdict, "SAFE"));

test("url: IP-address host is flagged (regression: regex was double-escaped)", () => {
  const r = inspectUrl("https://192.168.4.7/login");
  assert.ok(r.reasons.some((x) => /IP address/.test(x)));
});
test("url: http + credentials + IP is UNSAFE", () => assert.equal(inspectUrl("http://user:pw@10.0.0.1/a").verdict, "UNSAFE"));
test("url: plain https site is SAFE", () => assert.equal(inspectUrl("https://example.com/").verdict, "SAFE"));
test("url: scheme-less domain is accepted", () => assert.equal(inspectUrl("example.com").verdict, "SAFE"));
test("url: javascript: scheme is UNSAFE", () => assert.equal(inspectUrl("javascript:alert(1)").verdict, "UNSAFE"));
test("url: garbage is SUSPICIOUS not a crash", () => assert.equal(inspectUrl("http://").verdict, "SUSPICIOUS"));
test("url: shortener flagged", () => assert.ok(inspectUrl("https://bit.ly/abc").reasons.some((x) => /shortener/.test(x))));
test("url: punycode flagged", () => assert.ok(inspectUrl("https://xn--pple-43d.com").reasons.some((x) => /punycode/.test(x))));

test("apk: UTF-8 manifest permissions detected, dex regex works (regression)", () => {
  const r = analyzeApkContents(["classes.dex", "res/a.png"], Buffer.from("xx android.permission.SEND_SMS yy android.permission.READ_SMS"));
  assert.equal(r.verdict, "SUSPICIOUS");
  assert.ok(r.reasons.some((x) => /DEX/.test(x)));
});
test("apk: UTF-16 manifest permissions detected", () => {
  const m = Buffer.from("android.permission.BIND_ACCESSIBILITY_SERVICE android.permission.SEND_SMS android.permission.READ_SMS", "utf16le");
  assert.equal(analyzeApkContents(["classes2.dex"], m).verdict, "UNSAFE");
});
test("apk: clean manifest SAFE", () => assert.equal(analyzeApkContents(["classes.dex"], Buffer.from("hello")).verdict, "SAFE"));

test("magic: detects pdf/png/jpeg/webp/zip", () => {
  assert.equal(magicType(Buffer.from("%PDF-1.7")), "pdf");
  assert.equal(magicType(Buffer.from([137,80,78,71,13,10,26,10])), "png");
  assert.equal(magicType(Buffer.from([0xff,0xd8,0xff,0xe0])), "jpeg");
  assert.equal(magicType(Buffer.from("RIFF\0\0\0\0WEBPVP8 ")), "webp");
  assert.equal(magicType(Buffer.from([0x50,0x4b,3,4])), "zip");
});

test("file: txt with scam text + bad URL is flagged", async () => {
  const r = await inspectFile({ originalname: "a.txt", buffer: Buffer.from("Claim reward now! Share your OTP http://1.2.3.4/x") });
  assert.notEqual(r.verdict, "SAFE");
  assert.equal(r.urlsFound.length, 1);
});
test("file: unsupported extension", async () => assert.equal((await inspectFile({ originalname: "a.exe", buffer: Buffer.from("x") })).verdict, "SUSPICIOUS"));
test("file: empty file", async () => assert.equal((await inspectFile({ originalname: "a.txt", buffer: Buffer.alloc(0) })).verdict, "SUSPICIOUS"));
test("file: png extension with PDF content is mismatch", async () => assert.match((await inspectFile({ originalname: "a.png", buffer: Buffer.from("%PDF-1.4 x") })).reasons[0], /do not match/));
test("file: fake pdf rejected", async () => assert.equal((await inspectFile({ originalname: "a.pdf", buffer: Buffer.from("hello") })).verdict, "SUSPICIOUS"));

test("controller: validation", () => {
  let r = fakeRes(); controller.scanText({ body: {} }, r); assert.equal(r.code, 400);
  r = fakeRes(); controller.scanText({ body: { text: "hi", type: "fax" } }, r); assert.equal(r.code, 400);
  r = fakeRes(); controller.scanText({ body: { text: "hi", type: "email" } }, r); assert.equal(r.body.verdict, "SAFE");
  r = fakeRes(); controller.scanUrl({ body: {} }, r); assert.equal(r.code, 400);
  r = fakeRes(); controller.scanUrl({ body: { url: "https://example.com" } }, r); assert.equal(r.body.verdict, "SAFE");
});
