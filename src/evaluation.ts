/** Offline scoring of reviewer answers against explicitly supplied owned-fixture ground truth. */
export interface EvaluationAnswer { id: string; answer: string | null; }
export interface EvaluationScore { correct: number; incorrect: number; unanswered: number; unknownIds: string[]; }
export function scoreEvaluation(truth: readonly EvaluationAnswer[], answers: readonly EvaluationAnswer[]): EvaluationScore {
  const expected = new Map<string,string>(); for (const item of truth) { if (!item.id || item.answer === null || expected.has(item.id)) throw new TypeError("Ground truth requires unique IDs and answers."); expected.set(item.id,item.answer); }
  const provided = new Map<string,string | null>(); for (const item of answers) { if (!item.id || provided.has(item.id)) throw new TypeError("Answers require unique IDs."); provided.set(item.id,item.answer); }
  let correct=0, incorrect=0, unanswered=0; for (const [id,value] of expected) { const answer=provided.get(id); if (answer === undefined || answer === null) unanswered++; else if (answer === value) correct++; else incorrect++; }
  return {correct,incorrect,unanswered,unknownIds:[...provided.keys()].filter(id=>!expected.has(id)).sort()};
}
