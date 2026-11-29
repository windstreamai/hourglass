import { ModalClient } from "modal";
import { createModalBridgeDriver, createModalBridgeHttpServer } from "./modal-driver.mjs";

const apiKey = (process.env.MODAL_SANDBOX_API_KEY || "").trim();
const tokenId = (process.env.MODAL_TOKEN_ID || "").trim();
const tokenSecret = (process.env.MODAL_TOKEN_SECRET || "").trim();
const port = Number(process.env.PORT || 8788);
const host = process.env.HOST || "127.0.0.1";

if (!apiKey || !tokenId || !tokenSecret) {
  console.error(
    "Missing required environment variables: MODAL_SANDBOX_API_KEY, MODAL_TOKEN_ID, MODAL_TOKEN_SECRET",
  );
  process.exit(1);
}

const modalClient = new ModalClient({ tokenId, tokenSecret });
const driver = createModalBridgeDriver({
  modalClient,
  defaultAppName: process.env.MODAL_APP_NAME || "hourglass-sandboxes",
});
const server = createModalBridgeHttpServer({ driver, apiKey });

server.listen(port, host, () => {
  console.log(`Hourglass Modal gVisor bridge listening on http://${host}:${port}`);
});
