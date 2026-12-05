// One request's lookup key. The body is part of it because some reads are POSTs, such as rendering a rule's expression.
export const key = (method: string, path: string, body: string | null) => `${method} ${path}${body ? ` ${body}` : ''}`;

export interface Recording {
  time: string;
  // The app paths the recorder visited, so the replay check can open each.
  pages: string[];
  responses: Record<string, { status: number; type: string; body: string }>;
}
