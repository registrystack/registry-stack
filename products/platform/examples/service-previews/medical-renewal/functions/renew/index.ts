import { RegistryError } from "@registrystack/client/core";
import { defineFunction, FunctionProblem } from "../../generated/server.js";
import { handleRenewal } from "./renew.js";

export default defineFunction("renew", (request, ctx) => {
  // A licence holder renews their own licence, so a caller that is not a person is refused.
  if (ctx.caller.kind !== "person") return new Response(null, { status: 403 });
  const { licences } = ctx.asCaller;
  return handleRenewal(request, async ({ input, preconditions, idempotencyKey }) => {
    try {
      const result = await licences.invoke("renew", input, {
        accessProfile: "licence-holder",
        preconditions,
        idempotencyKey,
      });
      const recordId = result.data.results.licence?.recordId;
      if (!recordId) throw new Error("BReg returned no renewed licence.");
      return { recordId };
    } catch (error) {
      if (
        error instanceof RegistryError &&
        error.kind === "refused" &&
        !error.outcomeUnknown &&
        error.status &&
        error.status >= 400 &&
        error.status < 500 &&
        error.status !== 401 &&
        error.status !== 429
      ) {
        throw new FunctionProblem(error.status, "function.product-refused", "BReg refused the renewal.", {
          outcomeUnknown: false,
        });
      }
      throw error;
    }
  });
});
