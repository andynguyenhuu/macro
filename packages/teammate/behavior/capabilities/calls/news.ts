/**
 * News on a call: work the agent started for the people on it (handed off
 * from this call, or asked in this call's conversation) starting, finishing,
 * failing or getting stuck. The call reads the same job digests the agent's
 * job runner keeps (`.jobs/`, `jobs/digest.ts`) and tells its brain what
 * changed, so it can say "the drawing's done" instead of never knowing.
 *
 * News never cuts the agent off. It waits for a quiet moment (nobody talking,
 * the agent not speaking or thinking) and the agent then speaks up; or it goes
 * with the next line said to the agent, whichever comes first. A start only
 * ever goes with the next line: it is not worth speaking up for.
 */

import { fill } from '../../prompt/fill.ts';
import type { Digest } from '../jobs/digest.ts';
import { finalOf } from '../jobs/digest.ts';
import askText from './news-ask.md' with { type: 'text' };
import blockedText from './news-blocked.md' with { type: 'text' };
import doneText from './news-done.md' with { type: 'text' };
import doneQuietText from './news-done-quiet.md' with { type: 'text' };
import failedText from './news-failed.md' with { type: 'text' };
import failedQuietText from './news-failed-quiet.md' with { type: 'text' };
import sayText from './news-say.md' with { type: 'text' };
import startedText from './news-started.md' with { type: 'text' };

/** What happened to one piece of work. */
export type NewsKind = 'started' | 'done' | 'failed' | 'blocked';

export type News = {
  readonly id: string;
  readonly label: string;
  readonly kind: NewsKind;
  /** Its result, what stopped it, or what it waits on, in the job's own words; empty when it said none. */
  readonly text: string;
};

/** News the agent speaks up for, unasked. */
export const speaksUp = (news: News): boolean => news.kind !== 'started';

/** How much of a job's own words the brain gets: the rest is in the chat. */
const mostText = 1500;

/** Each job's status, to tell what changed since. */
export type Seen = ReadonlyMap<string, Digest['status']>;

export const seenOf = (digests: readonly Digest[]): Seen =>
  new Map(digests.map(({ id, status }) => [id, status]));

const lastReport = (digest: Digest): string =>
  (finalOf(digest) ?? digest.reports.at(-1))?.text.trim() ?? '';

/**
 * What changed for the jobs that are this call's (`ours`) since `before`: one
 * item per job that started, finished, failed or got stuck. A job that is new
 * since then counts from nothing, so one handed off and already finished is
 * news too. A cancelled job, or one only waiting its turn, is none.
 */
export const jobNews = (
  before: Seen,
  after: readonly Digest[],
  ours: (digest: Digest) => boolean
): readonly News[] =>
  after.flatMap((digest): News[] => {
    if (!ours(digest)) return [];
    const was = before.get(digest.id);
    if (was === digest.status) return [];
    const item = (kind: NewsKind, text = ''): News[] => [
      {
        id: digest.id,
        label: digest.label,
        kind,
        text: text.slice(0, mostText),
      },
    ];
    if (digest.status === 'running') return item('started');
    if (digest.status === 'done') return item('done', lastReport(digest));
    if (digest.status === 'failed') return item('failed', lastReport(digest));
    if (digest.status === 'blocked')
      return item('blocked', digest.blocker?.text ?? lastReport(digest));
    return [];
  });

const itemText = ({ label, kind, text }: News): string => {
  if (kind === 'started') return fill(startedText, { label });
  if (kind === 'blocked') return fill(blockedText, { label, text });
  if (kind === 'done')
    return text === ''
      ? fill(doneQuietText, { label })
      : fill(doneText, { label, text });
  return text === ''
    ? fill(failedQuietText, { label })
    : fill(failedText, { label, text });
};

const items = (news: readonly News[]): string => news.map(itemText).join('\n');

/** The news, for the brain to speak up with when nobody has spoken. */
export const sayContent = (news: readonly News[], silent: string): string =>
  fill(sayText, { items: items(news), silent });

/** The news, going with the next line said to the agent. */
export const askNews = (news: readonly News[]): string =>
  fill(askText, { items: items(news) });

/** How long the call must be quiet before the agent speaks up with news. */
export const quietMs = 1500;

/**
 * When to speak up: each poke (news arrived, someone started or stopped
 * talking) starts the wait again, and the agent speaks only once the call has
 * stayed quiet for `quietMs`. Anything that isn't quiet just waits for the
 * next poke.
 */
export const newsDesk = ({
  quiet,
  speak,
  after,
  wait = quietMs,
}: {
  /** Nobody talking, the agent idle, and news waiting that it speaks up for. */
  readonly quiet: () => boolean;
  readonly speak: () => void;
  /** Runs `run` in `ms`; returns what cancels it. */
  readonly after: (ms: number, run: () => void) => () => void;
  readonly wait?: number;
}) => {
  let cancel: (() => void) | undefined;
  return {
    poke: (): void => {
      cancel?.();
      cancel = undefined;
      if (!quiet()) return;
      cancel = after(wait, () => {
        cancel = undefined;
        if (quiet()) speak();
      });
    },
    stop: (): void => {
      cancel?.();
      cancel = undefined;
    },
  };
};

/** Where the jobs are, as much as a call reads. */
export type JobFeed = {
  readonly list: () => Promise<readonly Digest[]>;
  /** Says "look again" whenever a job file may have changed. */
  readonly changes: () => AsyncIterable<void>;
};

/**
 * Watches the jobs for this call's news until `stop`: reads them once, then
 * again at each change, and hands each change's news to `onNews`. A read
 * that fails is logged and skipped; the next change reads again.
 */
export const watchJobs = ({
  feed,
  ours,
  onNews,
  emit,
}: {
  readonly feed: JobFeed;
  readonly ours: (digest: Digest) => boolean;
  readonly onNews: (news: readonly News[]) => void;
  readonly emit: (type: string, data?: Record<string, unknown>) => void;
}): { readonly stop: () => void; readonly done: Promise<void> } => {
  let stopped = false;
  const done = (async () => {
    let seen: Seen;
    try {
      seen = seenOf(await feed.list());
    } catch (error) {
      emit('news.error', { error: String(error) });
      seen = new Map();
    }
    for await (const _ of feed.changes()) {
      if (stopped) return;
      let now: readonly Digest[];
      try {
        now = await feed.list();
      } catch (error) {
        emit('news.error', { error: String(error) });
        continue;
      }
      if (stopped) return;
      const news = jobNews(seen, now, ours);
      seen = seenOf(now);
      if (news.length === 0) continue;
      emit('news.jobs', {
        news: news.map(({ id, kind }) => ({ id, kind })),
      });
      onNews(news);
    }
  })();
  return {
    stop: () => {
      stopped = true;
    },
    done,
  };
};

/**
 * Changes, and a "look again" every `ms` besides: a file watch can miss a
 * change (or not start at all), and a call is short enough that a missed
 * finish matters.
 */
export const withPolls = (
  changes: AsyncIterable<void>,
  sleep: (ms: number) => Promise<void>,
  ms: number
): AsyncIterable<void> => ({
  [Symbol.asyncIterator]: () => {
    const source = changes[Symbol.asyncIterator]();
    // One read of the source at a time, kept across polls.
    let next: Promise<unknown> | undefined;
    return {
      next: async () => {
        next ??= source.next().then(() => {
          next = undefined;
        });
        await Promise.race([next, sleep(ms)]);
        return { done: false, value: undefined };
      },
    };
  },
});
