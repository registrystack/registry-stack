import { RegistryError } from "@registrystack/client/core";
import { defineFunction } from "../../generated/server.js";
import { handleRenewal } from "./renew.js";

export default defineFunction((request, { licences }) =>
  handleRenewal(request, async ({ input, preconditions, idempotencyKey }) => {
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
        !error.outcomeUnknown &&
        error.status &&
        error.status >= 400 &&
        error.status < 500
      ) {
        return { status: error.status };
      }
      throw error;
    }
  }),
);
