import { readFile } from "node:fs/promises";
import { WASI } from "node:wasi";

const [path] = process.argv.slice(2);
if (!path) throw new Error("Usage: node run-wasi.mjs BENCHMARK.wasm");

const wasi = new WASI({ version: "preview1" });
const { instance } = await WebAssembly.instantiate(
  await readFile(path),
  wasi.getImportObject(),
);
wasi.start(instance);
