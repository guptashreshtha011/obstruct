export class ObstructError extends Error { constructor(message: string, public readonly code: "CONFIG" | "POLICY" | "OPERATION" = "OPERATION") { super(message); this.name = "ObstructError"; } }
