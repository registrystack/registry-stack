// Task helpers over the generated clients: Proposals as plain data with commands, files in
// the Document Store, and review tasks in Casework. The generated service file attaches them
// as `registry.proposals`, `registry.documents` and, in a page client, `registry.casework.reviews`.

export { withRegistryMetadata, type RegistryMetadata } from './registry.ts'

export {
  availabilityMessages,
  proposalCommands,
  proposalFromServed,
  proposalStatus,
} from './proposals.ts'
export type {
  AttachmentView,
  Availability,
  CommandName,
  JsonChanges,
  JsonObject,
  ProgressCallback,
  Proposal,
  ProposalClient,
  ProposalCommands,
  ProposalListFilter,
  ProposalListRow,
  ProposalState,
  ProposalStatus,
  ProposalTarget,
  ServedApplication,
  ServedApplicationStatus,
  ServedLink,
  ServedProposal,
  ServedSlot,
  Turn,
  TypedProposalCommands,
} from './proposals.ts'

export { documentCommands, saveBlob } from './files.ts'
export type {
  Custodian,
  SignedInPerson,
  DocumentClient,
  DocumentCommands,
  DocumentGrantView,
  DocumentStatus,
  DocumentView,
} from './files.ts'

export { caseworkCommands, reviewTaskStatus } from './casework.ts'
export type {
  CaseworkClient,
  CaseworkCommands,
  NextReviewTaskFilter,
  OwnReviewDecision,
  ReviewDecision,
  ReviewPage,
  ReviewPrincipal,
  ReviewTask,
  ReviewTaskAskRequest,
  ReviewTaskAsked,
  ReviewTaskContext,
  ReviewTaskDraft,
  ReviewTaskFilter,
  ReviewTaskRef,
  ReviewTaskStatus,
  SupervisoryReviewTask,
} from './casework.ts'
