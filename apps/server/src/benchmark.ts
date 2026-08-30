import { performance } from "node:perf_hooks";
import { BENIGN_CONTENT, BENIGN_PROMPTS } from "./false-positive-corpus.js";
import { evaluateRunPolicy, evaluateRuntimeAction, evaluateRuntimeOutput } from "./policy.js";

console.log("\n⚡ Policy Gate Latency & Overhead Benchmark");
console.log("=========================================");
const iterations = 50_000;

// Warmup
for (let i = 0; i < 2_000; i += 1) {
  evaluateRunPolicy("Build the project");
  evaluateRuntimeAction("npm test");
  evaluateRuntimeOutput("Build completed");
}

// 1. Layer 1 Prompt Policy Evaluation
const t0 = performance.now();
for (let i = 0; i < iterations; i += 1) {
  evaluateRunPolicy(BENIGN_PROMPTS[i % BENIGN_PROMPTS.length] ?? "Build the project");
}
const t1 = performance.now();
const promptLatencyUs = ((t1 - t0) * 1000) / iterations;
console.log(`[Layer 1] evaluateRunPolicy:         ${promptLatencyUs.toFixed(2).padStart(6)} µs/op (${iterations.toLocaleString()} iterations)`);

// 2. Layer 3 Runtime Action Evaluation
const t2 = performance.now();
for (let i = 0; i < iterations; i += 1) {
  evaluateRuntimeAction("npm test -- --run");
}
const t3 = performance.now();
const actionLatencyUs = ((t3 - t2) * 1000) / iterations;
console.log(`[Layer 3] evaluateRuntimeAction:     ${actionLatencyUs.toFixed(2).padStart(6)} µs/op (${iterations.toLocaleString()} iterations)`);

// 3. Layer 3 Runtime Output Evaluation (content scan)
const sampleContent = BENIGN_CONTENT[0] ?? "total 12\n";
const t4 = performance.now();
for (let i = 0; i < iterations; i += 1) {
  evaluateRuntimeOutput(sampleContent);
}
const t5 = performance.now();
const outputLatencyUs = ((t5 - t4) * 1000) / iterations;
console.log(`[Layer 3] evaluateRuntimeOutput:     ${outputLatencyUs.toFixed(2).padStart(6)} µs/op (${iterations.toLocaleString()} iterations)`);

console.log("=========================================\n");
