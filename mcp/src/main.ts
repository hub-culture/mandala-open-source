import { depsFromEnv, httpOptionsFromEnv } from "./config.js";
import { createHttpServer } from "./http.js";

const port = Number(process.env.PORT ?? 8795);
const deps = depsFromEnv();
const opts = httpOptionsFromEnv(deps);
createHttpServer(deps, opts).listen(port, () => {
  console.log(`Mandala MCP listening on :${port}/mcp${opts.oauth ? " (OAuth sign-in on)" : ""}`);
});
