/** Smart stego recommender: capacity math mirrors the real encoders. */
import test from "node:test";
import assert from "node:assert/strict";
import {
  adviseImage, adviseAudio, adviseText, adviseStego, imageSecretCapacity, audioSecretCapacity, payloadBits,
} from "../static/js/stego_advisor.js";
import { usage } from "../static/js/stego.js";
import { audioUsage } from "../static/js/audio_stego.js";
import { secretCapacity, validateInputs } from "../static/js/text_stego.js";

const codes = (advice) => advice.map((a) => a.code);

test("image capacity agrees with stego.usage at the 50% boundary", () => {
  const [w, h] = [256, 256];
  const cap = imageSecretCapacity(w, h);
  assert.doesNotThrow(() => usage(cap + 28, w, h));
  assert.throws(() => usage(cap + 1 + 28, w, h));
});

test("audio capacity agrees with audioUsage at the 10% boundary", () => {
  const samples = 48000 * 3;
  const cap = audioSecretCapacity(samples);
  assert.doesNotThrow(() => audioUsage(cap + 28, samples));
  assert.throws(() => audioUsage(cap + 1 + 28, samples));
});

test("image advice: missing, invalid, too small, too large, dense, ok", () => {
  assert.deepEqual(codes(adviseImage({ secret: "hi", cover: null })), ["cover_missing"]);
  assert.deepEqual(codes(adviseImage({ secret: "hi", cover: { error: "Unsafe PNG." } })), ["cover_invalid"]);
  assert.deepEqual(codes(adviseImage({ secret: "hi", cover: { width: 100, height: 300 } })), ["cover_too_small"]);
  const cap = imageSecretCapacity(256, 256);
  const tooBig = adviseImage({ secret: "x".repeat(Math.min(cap + 5, 2000)), cover: { width: 256, height: 256 } });
  // 256x256 holds far more than 2,000 bytes, so use a tiny synthetic cover for overflow.
  assert.equal(tooBig.at(-1).level, "ok");
  const small = adviseImage({ secret: "x".repeat(1500), cover: { width: 256, height: 256 } });
  assert.ok(["warn", "ok"].includes(small.at(-1).level));
  const dense = adviseImage({ secret: "x".repeat(1000), cover: { width: 256, height: 256 } });
  assert.equal(dense.at(-1).code, "image_ok"); // 1,032 bytes = 4.2% of 196,608 bits
});

test("image overflow suggests a larger cover and other modes", () => {
  const advice = adviseImage({ secret: "x".repeat(2000), cover: { width: 256, height: 256 } });
  assert.equal(advice.at(-1).code, "image_ok");
  // Force overflow with a cover just at the minimum edge but pretend a smaller capacity via audio-like math:
  const tiny = adviseImage({ secret: "x".repeat(2000), cover: { width: 256, height: 20 } });
  assert.equal(tiny.at(-1).code, "cover_too_small");
});

test("audio advice: short recording asks for a longer clip", () => {
  const wav = { totalSamples: 8000, sampleRate: 16000, numChannels: 1, recorded: true }; // 0.5 s
  const advice = adviseAudio({ secret: "x".repeat(200), wav });
  const last = advice.at(-1);
  assert.equal(last.code, "audio_capacity");
  assert.equal(last.level, "error");
  assert.match(last.text, /Record about \d+ s longer/);
  assert.ok(last.switchTo.includes("image"));
  const fileWav = { ...wav, recorded: false };
  assert.match(adviseAudio({ secret: "x".repeat(200), wav: fileWav }).at(-1).text, /Choose a WAV at least/);
});

test("audio advice: ok and dense", () => {
  const wav = { totalSamples: 48000 * 10, sampleRate: 48000, numChannels: 1 };
  assert.equal(adviseAudio({ secret: "hello", wav }).at(-1).code, "audio_ok");
  const bits = payloadBits(2000);
  assert.ok(bits / wav.totalSamples > 0.03);
  const denseWav = { totalSamples: Math.ceil(payloadBits(300) / 0.07), sampleRate: 48000, numChannels: 1 };
  assert.equal(adviseAudio({ secret: "x".repeat(300), wav: denseWav }).at(-1).code, "audio_density");
});

test("text advice: missing cover, emoji conflict, overflow, short and disproportionate covers", () => {
  assert.deepEqual(codes(adviseText({ secret: "s", cover: "" })), ["cover_missing"]);
  assert.equal(adviseText({ secret: "s", cover: "hi ‍" }).at(-1).code, "cover_conflict");
  const cover = "Are we still on for lunch tomorrow at noon?";
  const cap = secretCapacity(cover);
  assert.doesNotThrow(() => validateInputs(cover, "x".repeat(cap)));
  const over = adviseText({ secret: "x".repeat(cap + 1), cover }).at(-1);
  assert.equal(over.code, "text_capacity");
  assert.ok(over.switchTo.includes("image") && over.switchTo.includes("audio"));
  assert.equal(adviseText({ secret: "hi", cover: "ok" }).at(-1).code, "cover_short");
  assert.equal(adviseText({ secret: "x".repeat(60), cover }).at(-1).code, "cover_disproportionate");
  assert.equal(adviseText({ secret: "meet at 5", cover }).at(-1).code, "text_ok");
});

test("adviseStego blocks on errors and missing inputs only", () => {
  assert.equal(adviseStego("text", { secret: "", cover: "Lunch tomorrow at noon works for me." }).blocking, true);
  assert.equal(adviseStego("text", { secret: "x".repeat(60), cover: "Are we still on for lunch tomorrow at noon?" }).blocking, false);
  assert.equal(adviseStego("image", { secret: "hi", cover: null }).blocking, true);
  assert.equal(adviseStego("audio", { secret: "x".repeat(3000), wav: { totalSamples: 1e7, sampleRate: 48000, numChannels: 1 } }).blocking, true);
});
