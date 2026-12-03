import { expect, test } from 'bun:test';
import { created, type Digest } from '../../jobs/digest.ts';
import {
  askNews,
  callQuiet,
  jobNews,
  newsDesk,
  sayContent,
  seenOf,
  watchJobs,
  withPolls,
} from '../news.ts';

const at = Temporal.Instant.from('2026-12-03T21:28:00Z');
const job = (
  id: string,
  status: Digest['status'],
  more: Partial<Digest> = {}
): Digest => ({
  ...created({ id, label: `the ${id} drawing`, request: 'draw it', now: at }),
  status,
  ...more,
});
const final = (text: string, outcome: 'done' | 'failed') => ({
  reports: [
    {
      kind: 'final' as const,
      text,
      outcome,
      at: at.toString(),
      delivery: { status: 'none' as const },
    },
  ],
});
const all = () => true;

test('a job that starts, finishes, fails or gets stuck is news, with its own words; waiting its turn or nothing new is none', () => {
  const before = seenOf([
    job('dog', 'running'),
    job('frog', 'queued'),
    job('cat', 'running'),
    job('bird', 'running'),
    job('same', 'running'),
  ]);
  const news = jobNews(
    before,
    [
      job('dog', 'done', final('Here it is: the dog.', 'done')),
      job('frog', 'running'),
      job('cat', 'failed', final('The site was down.', 'failed')),
      job('bird', 'blocked', {
        blocker: { text: 'Someone must pass a check.', at: at.toString() },
      }),
      job('same', 'running'),
      job('new', 'queued'),
      job('gone', 'cancelled'),
    ],
    all
  );
  expect(news).toEqual([
    {
      id: 'dog',
      label: 'the dog drawing',
      kind: 'done',
      text: 'Here it is: the dog.',
    },
    { id: 'frog', label: 'the frog drawing', kind: 'started', text: '' },
    {
      id: 'cat',
      label: 'the cat drawing',
      kind: 'failed',
      text: 'The site was down.',
    },
    {
      id: 'bird',
      label: 'the bird drawing',
      kind: 'blocked',
      text: 'Someone must pass a check.',
    },
  ]);
});

test("a job new since the call began counts from nothing: one handed off and already done is news; someone else's isn't", () => {
  const news = jobNews(
    new Map(),
    [job('mine', 'done', final('Done.', 'done')), job('theirs', 'done')],
    ({ id }) => id === 'mine'
  );
  expect(news.map(({ id, kind }) => [id, kind])).toEqual([['mine', 'done']]);
});

test('the brain hears the news in plain words, never as task ids or queue states', () => {
  const news = jobNews(
    new Map(),
    [job('dog', 'done', final('Drawn.', 'done')), job('frog', 'running')],
    all
  );
  const said = sayContent(news, '(silent)');
  const asked = askNews(news);
  for (const text of [said, asked]) {
    expect(text).toContain('"the dog drawing" is done. Its result: Drawn.');
    expect(text).toContain('"the frog drawing" has started.');
    expect(text).not.toMatch(/\bqueued\b|\bjob id\b/);
  }
  expect(said).toContain('(silent)');
});

/** Timers the test runs by hand. */
const timers = () => {
  const due: { readonly run: () => void; cancelled: boolean }[] = [];
  return {
    after: (_ms: number, run: () => void) => {
      const timer = { run, cancelled: false };
      due.push(timer);
      return () => {
        timer.cancelled = true;
      };
    },
    fire: () => {
      for (const timer of due.splice(0)) if (!timer.cancelled) timer.run();
    },
  };
};

test('news waits for a quiet call: the agent speaks up only once nobody has talked for the whole wait', () => {
  const time = timers();
  let quiet = false;
  let spoke = 0;
  const desk = newsDesk({
    quiet: () => quiet,
    speak: () => spoke++,
    after: time.after,
  });
  // The agent is mid-sentence: nothing is even scheduled.
  desk.poke();
  time.fire();
  expect(spoke).toBe(0);
  // It finished; then someone started talking before the wait ran out.
  quiet = true;
  desk.poke();
  quiet = false;
  desk.poke();
  time.fire();
  expect(spoke).toBe(0);
  // Quiet again, and it stays quiet.
  quiet = true;
  desk.poke();
  time.fire();
  expect(spoke).toBe(1);
});

test('a missed file change is still seen: a poll says "look again" while the watch is silent', async () => {
  let release: (() => void) | undefined;
  const silentWatch: AsyncIterable<void> = {
    [Symbol.asyncIterator]: () => ({
      next: () =>
        new Promise((resolve) => {
          release = () => resolve({ done: false, value: undefined });
        }),
    }),
  };
  let polls = 0;
  const changes = withPolls(
    silentWatch,
    async () => {
      polls++;
    },
    10
  )[Symbol.asyncIterator]();
  await changes.next();
  await changes.next();
  expect(polls).toBe(2);
  release?.();
  await changes.next();
  expect(polls).toBe(3);
});

test('the call is quiet only with nobody talking, the agent idle, and no finished line still waiting on it', () => {
  const time = timers();
  let changes = 0;
  const calm = callQuiet({ after: time.after, changed: () => changes++ });
  expect(calm.quiet()).toBe(true);
  // Two people talk over each other; one stops.
  calm.talking('ann', true);
  calm.talking('bob', true);
  calm.talking('ann', false);
  expect(calm.quiet()).toBe(false);
  calm.talking('bob', false);
  // They stopped, but the agent may still answer: not quiet yet.
  expect(calm.quiet()).toBe(false);
  // The agent answers: that settles the line, but it is speaking.
  calm.agent(false);
  expect(calm.quiet()).toBe(false);
  calm.agent(true);
  expect(calm.quiet()).toBe(true);
  // A line that wasn't for the agent settles at once.
  calm.talking('ann', true);
  calm.talking('ann', false);
  calm.settled();
  expect(calm.quiet()).toBe(true);
  // A line nobody answers, or with no words, settles after the wait.
  calm.talking('ann', true);
  calm.talking('ann', false);
  expect(calm.quiet()).toBe(false);
  time.fire();
  expect(calm.quiet()).toBe(true);
  expect(changes).toBeGreaterThan(0);
});

test('a stopped desk never speaks, even with a wait already running', () => {
  const time = timers();
  let spoke = 0;
  const desk = newsDesk({
    quiet: () => true,
    speak: () => spoke++,
    after: time.after,
  });
  desk.poke();
  desk.stop();
  time.fire();
  desk.poke();
  time.fire();
  expect(spoke).toBe(0);
});

test('a file watch that fails to start leaves the polls going', async () => {
  const broken: AsyncIterable<void> = {
    [Symbol.asyncIterator]: () => ({
      next: () => Promise.reject(new Error('ENOSPC')),
    }),
  };
  let polls = 0;
  const changes = withPolls(
    broken,
    async () => {
      polls++;
    },
    10
  )[Symbol.asyncIterator]();
  await changes.next();
  await changes.next();
  await changes.next();
  expect(polls).toBe(3);
});

test('news watching that fails ends quietly, said in the log, and never throws into the call', async () => {
  const events: string[] = [];
  const watch = watchJobs({
    feed: {
      list: async () => [],
      changes: () => ({
        [Symbol.asyncIterator]: () => ({
          next: () => Promise.reject(new Error('gone')),
        }),
      }),
    },
    ours: all,
    onNews: () => undefined,
    emit: (type) => events.push(type),
  });
  await watch.done;
  expect(events).toEqual(['news.error']);
});
