// KAN-418: a draft never touches the saved version until Save.
import { describe, expect, it } from 'vitest';
import { acceptSaved, discardDraft, editDraft, openDraft } from '@/lib/dashboards/draft';
import { validDashboard } from './helpers/dashboards';

describe('dashboard draft', () => {
  it('edit marks dirty; editing back to the saved value clears dirty', () => {
    const s0 = openDraft(validDashboard());
    expect(s0.dirty).toBe(false);
    const s1 = editDraft(s0, (d) => ({ ...d, name: 'Office' }));
    expect(s1.dirty).toBe(true);
    expect(s1.draft.name).toBe('Office');
    const s2 = editDraft(s1, (d) => ({ ...d, name: 'Home network' }));
    expect(s2.dirty).toBe(false);
  });

  it('dirty ignores key order', () => {
    const saved = validDashboard();
    const { gadgets, ...rest } = saved;
    const reordered = { gadgets, ...rest };
    expect(Object.keys(reordered)[0]).toBe('gadgets');
    expect(editDraft(openDraft(saved), () => reordered).dirty).toBe(false);
  });

  it('discard restores the saved version', () => {
    const s1 = editDraft(openDraft(validDashboard()), (d) => ({ ...d, gadgets: [], layout: { cols: 12, items: [] } }));
    const s2 = discardDraft(s1);
    expect(s2.draft).toEqual(validDashboard());
    expect(s2.dirty).toBe(false);
  });

  it('the saved version is never changed by edit, even by a mutating update', () => {
    const saved = validDashboard();
    const s0 = openDraft(saved);
    editDraft(s0, (d) => {
      d.name = 'mutated';
      d.gadgets.pop();
      return d;
    });
    expect(s0.saved).toEqual(validDashboard());
    expect(saved).toEqual(validDashboard());
  });

  it('acceptSaved makes the new version both saved and draft', () => {
    const s1 = editDraft(openDraft(validDashboard()), (d) => ({ ...d, name: 'Office' }));
    const next = { ...s1.draft, revision: 1 };
    expect(acceptSaved(s1, next, s1.draft)).toEqual({ saved: next, draft: next, dirty: false });
  });

  it('acceptSaved after a discard during the save takes the server version, clean', () => {
    const sentState = editDraft(openDraft(validDashboard()), (d) => ({ ...d, name: 'Office' }));
    const discarded = discardDraft(sentState);
    const saved = { ...sentState.draft, revision: 1 };
    expect(acceptSaved(discarded, saved, sentState.draft)).toEqual({ saved, draft: saved, dirty: false });
  });

  it('acceptSaved keeps edits made after the save was sent, with the server fields from the saved version', () => {
    const sentState = editDraft(openDraft(validDashboard()), (d) => ({ ...d, name: 'Office' }));
    const sent = sentState.draft;
    const later = editDraft(sentState, (d) => ({ ...d, folder: 'Work' }));
    const saved = { ...sent, revision: 1, updatedAt: sent.updatedAt + 10 };
    const next = acceptSaved(later, saved, sent);
    expect(next.saved).toEqual(saved);
    expect(next.draft).toEqual({ ...saved, folder: 'Work' });
    expect(next.dirty).toBe(true);
  });
});
