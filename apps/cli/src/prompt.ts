import { createInterface } from 'node:readline';
import { Writable } from 'node:stream';

/** Asks questions in order. Hidden answers are never echoed. */
export async function ask(questions: { text: string; hidden?: boolean }[]): Promise<string[]> {
  if (!questions.length) return [];
  if (!process.stdin.isTTY) {
    let input = '';
    for await (const chunk of process.stdin) input += chunk;
    const lines = input.split(/\r?\n/);
    return questions.map((_, i) => (lines[i] ?? '').trim());
  }
  let muted = false;
  const output = new Writable({
    write(chunk, _encoding, done) {
      if (!muted) process.stdout.write(chunk);
      done();
    },
  });
  const rl = createInterface({ input: process.stdin, output, terminal: true });
  const answers: string[] = [];
  try {
    for (const { text, hidden } of questions) {
      const answer = new Promise<string>((resolve, reject) => {
        rl.once('close', () => reject(new Error('Cancelled')));
        rl.question(text, resolve);
      });
      muted = Boolean(hidden);
      answers.push((await answer).trim());
      if (muted) process.stdout.write('\n');
      muted = false;
      rl.removeAllListeners('close');
    }
  } finally {
    rl.close();
  }
  return answers;
}
