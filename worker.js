import { seal, open, inspect, fingerprint } from "./core.js";
self.onmessage = async ({ data }) => {
  try {
    const input = new Uint8Array(data.bytes);
    if (data.mode !== "seal" && data.mode !== "open")
      throw Error("Unknown operation.");
    const output = await (data.mode === "seal"
      ? seal(input, data.password)
      : open(input, data.password));
    const envelope = data.mode === "seal" ? output : input;
    self.postMessage(
      {
        id: data.id,
        bytes: output.buffer,
        metadata: {
          ...inspect(envelope),
          authenticated: true,
          ciphertextSha256: await fingerprint(envelope),
        },
      },
      [output.buffer],
    );
  } catch (error) {
    self.postMessage({ id: data.id, error: error.message });
  }
};
