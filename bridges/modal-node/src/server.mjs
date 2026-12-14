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
const defaultAppName = process.env.MODAL_APP_NAME || "hourglass-sandboxes";
const driver = createModalBridgeDriver({ modalClient, defaultAppName });
const windowsDriver = process.env.MODAL_WINDOWS_ENABLED === "1"
  ? createModalBridgeDriver({ modalClient, defaultAppName, windows: true })
  : undefined;
const server = createModalBridgeHttpServer({ driver, windowsDriver, apiKey });

server.listen(port, host, () => {
  console.log(`Hourglass Modal bridge listening on http://${host}:${port}`);
});
