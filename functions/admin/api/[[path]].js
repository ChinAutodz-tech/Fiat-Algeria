import api from "../../../worker/index.js";

export async function onRequest(context) {
  const incoming = new URL(context.request.url);
  incoming.pathname = incoming.pathname.replace(/^\/admin\/api\//, "/api/admin/");
  const rewritten = new Request(incoming.toString(), context.request);
  return api.fetch(rewritten, context.env);
}
