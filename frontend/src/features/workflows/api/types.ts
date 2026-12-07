/** Response shapes of the implemented workflow API (see backend OpenAPI / Swagger). */

/** Identifies one version, as in a comparison's `baseVersion`. */
export type VersionReference = {
  versionId: string;
  /** e.g. "v1", "v2" — issued by the server. Older versions may be "v1.1". */
  versionLabel: string;
  createdAt: string;
};

/**
 * Publication state of one of the owner's versions. Only `published` is public;
 * `private` (never published) and `withdrawn` both show as not public.
 */
export type PublicationStatus = 'private' | 'published' | 'withdrawn';

/** A version as returned by the version list and workflow detail. */
export type VersionMetadata = VersionReference & {
  publicationStatus: PublicationStatus;
  /** False after the owner blocked downloads. The version can still be viewed and compared. */
  downloadEnabled: boolean;
  /**
   * SHA-256 (lowercase hex) and byte size of the exact bytes the server stored.
   * Both are null for versions registered before they were recorded (#29).
   */
  sha256: string | null;
  sizeBytes: number | null;
  /** Only on deleted versions, which are listed with `includeDeleted=true`. */
  deletedAt?: string;
  /** Deadline for restoring a deleted version, shown exactly as the server sent it. */
  restoreUntil?: string;
};

export type WorkflowSummary = {
  workflowId: string;
  title: string;
  latestVersion: VersionMetadata | null;
  /** Only on deleted workflows, which are listed with `includeDeleted=true`. */
  deletedAt?: string;
  restoreUntil?: string;
};

export type DeletionResult = {
  workflowId: string;
  /** null when the whole workflow was deleted directly. */
  versionId: string | null;
  /** True when the whole workflow is now deleted, also after deleting its last version. */
  workflowDeleted: boolean;
  deletedAt: string;
  restoreUntil: string;
};

export type RestoreResult = {
  workflowId: string;
  /** True when this request also brought back the deleted workflow. */
  workflowRestored: boolean;
  restoredVersionIds: string[];
  /** Versions deleted together that could not be restored, e.g. the file is gone. */
  unavailableVersionIds: string[];
};

export type DownloadAvailability = {
  workflowId: string;
  versionId: string;
  downloadEnabled: boolean;
};

export type WorkflowDetail = WorkflowSummary & { createdAt: string };

export type UploadResult = {
  workflowId: string;
  versionId: string;
  versionLabel: string;
};

export type UpdateType = 'MINOR' | 'MAJOR';

export type RedistributionType =
  'MIT' | 'CC_BY_4_0' | 'PERSONAL_USE_ONLY' | 'CUSTOM';

/** The owner confirms each item by reading the original JSON of the version. */
export type SensitiveDataReview = {
  noSecrets: boolean;
  noDirectAuthHeaders: boolean;
  noPinData: boolean;
  noPersonalData: boolean;
  noInternalAddresses: boolean;
};

/** Body of the publish request. Optional text is left out when empty. */
export type PublishInput = {
  authorDisplayName?: string;
  sourceUrl?: string;
  redistributionType: RedistributionType;
  redistributionNote?: string;
  sensitiveDataReview: SensitiveDataReview;
};

/** How the public list is ordered (the server's `sort` values). */
export type PublicSort = 'name' | 'createdAt' | 'updatedAt';

/** One published version, as the public list and the version switcher show it. */
export type PublicVersionSummary = {
  versionId: string;
  versionLabel: string;
  createdAt: string;
  publishedAt: string;
};

/** A workflow in the public list, with its representative published version. */
export type PublicWorkflowItem = {
  workflowId: string;
  title: string;
  createdAt: string;
  latestPublishedVersion: PublicVersionSummary;
};

export type PublicRedistribution = {
  type: RedistributionType;
  note: string | null;
  summary: string;
};

/**
 * The scan result the publication was based on. The codes are open: an unknown
 * value must still show, so they are plain strings and the labels fall back.
 */
export type PublicScanSummary = {
  /** `checked`, `partial` or `unsupported`. */
  analysisCoverage: string;
  /** `current`, `outdated` or `unknown`, as of the day it was published. */
  freshnessAtPublication: string;
  finishedAt: string;
  versions: {
    engineVersion: string;
    rulesVersion: string;
    adapterVersion: string;
  };
  policy: {
    policyVersion: string;
    /** `allow` or `review` for a published version. */
    decision: string;
    warning: boolean;
  };
  headline: string;
  findingCount: number;
  highRiskFindingCount: number;
  analysisGapCount: number;
};

/**
 * Public application guide attached to a published version (contract-based,
 * pending backend #92 OpenAPI finalization).
 */
export type PublicWorkflowGuide = {
  contentMarkdown: string;
  aiGenerated: boolean;
  editedByAuthor: boolean;
  createdAt: string;
  updatedAt: string;
};

/** Owner-view application guide for one version (contract-based, pending #92). */
export type VersionGuide = PublicWorkflowGuide & {
  workflowId: string;
  versionId: string;
  /** LLM model recorded when generated by AI (e.g. `gpt-6-luna`), if provided. */
  model?: string | null;
};

export type PublicVersionDetail = PublicVersionSummary & {
  sha256: string;
  sizeBytes: number;
  authorDisplayName: string;
  /** Always present; null when the owner gave none. */
  sourceUrl: string | null;
  redistribution: PublicRedistribution;
  /** The service-wide notice about what a static scan means. */
  notice: string;
  scanSummary: PublicScanSummary;
  /** Optional until backend #92 includes guide in public detail responses. */
  guide?: PublicWorkflowGuide | null;
};

/** The chosen published version plus the published versions to switch to. */
export type PublicWorkflowDetail = {
  workflowId: string;
  title: string;
  createdAt: string;
  publishedVersions: PublicVersionSummary[];
  version: PublicVersionDetail;
};

/** Answer of publish and withdraw: the state the server now holds. */
export type PublicationResult = {
  workflowId: string;
  versionId: string;
  publicationStatus: PublicationStatus;
};

export type ChangeKind =
  | 'NODE_ADDED'
  | 'NODE_REMOVED'
  | 'NODE_MODIFIED'
  | 'CONNECTION_ADDED'
  | 'CONNECTION_REMOVED';

/** `before`/`after` are present only for fields the server considers safe to show. */
export type FieldChange = {
  path: string;
  before?: string | number | boolean;
  after?: string | number | boolean;
};

export type Change = {
  kind: ChangeKind;
  targetId: string;
  fields: FieldChange[];
};

export type GraphNode = { id: string; label?: string; type?: string };
export type GraphConnection = {
  id: string;
  sourceId: string;
  targetId: string;
};
export type Graph = { nodes: GraphNode[]; connections: GraphConnection[] };

export type ComparisonSummary = {
  nodesAdded: number;
  nodesRemoved: number;
  nodesModified: number;
  connectionsAdded: number;
  connectionsRemoved: number;
};

export type Comparison = {
  /** Valid for registration until `expiresAt` (24 hours). */
  comparisonId: string;
  baseVersion: VersionReference;
  expiresAt: string;
  summary: ComparisonSummary;
  graphs: { base: Graph; candidate: Graph };
  changes: Change[];
};
