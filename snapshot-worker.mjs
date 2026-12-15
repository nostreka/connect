// SPDX-License-Identifier: MPL-2.0
import { DatabaseSync } from "node:sqlite";
import { parentPort, workerData } from "node:worker_threads";

const db = new DatabaseSync(workerData.path);
db.exec(`
  PRAGMA foreign_keys = ON;
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = NORMAL;
  PRAGMA secure_delete = FAST;
  PRAGMA busy_timeout = 5000;
  PRAGMA temp_store = MEMORY;
  PRAGMA mmap_size = 67108864;
`);
const updateBox = db.prepare("UPDATE accounts SET revision=revision+1, box=? WHERE id=? AND revision=? RETURNING revision, epoch");
const selectBox = db.prepare("SELECT revision,epoch,box FROM accounts WHERE id=? AND revision!=?");

parentPort.on("message", ({ id, op, account, revision, box }) => {
  try {
    if (op === "write") {
      const row = updateBox.get(box, account, revision);
      parentPort.postMessage({ id, ok: true, row: row ?? null });
      return;
    }
    const snapshot = selectBox.get(account, revision) ?? null;
    const transfer = snapshot?.box instanceof Uint8Array &&
      snapshot.box.byteOffset === 0 && snapshot.box.byteLength === snapshot.box.buffer.byteLength
      ? [snapshot.box.buffer] : [];
    parentPort.postMessage({ id, ok: true, snapshot }, transfer);
  } catch (error) {
    parentPort.postMessage({ id, ok: false, message: error?.message || "Snapshot worker error" });
  }
});
