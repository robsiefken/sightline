import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Boxes, MapPin, Pencil, Plus, Trash2, UserRound, Users, X } from 'lucide-react';
import type { Person, Site } from '../../shared/types';
import { apiDelete, apiGet, apiPatch, apiPost, formatDateTime, pluralize, timeAgo } from '../lib/api';
import { useAppActions } from '../lib/app-context';
import { ConfirmDialog, EmptyState, Field, InlineNotice, Modal, PageSkeleton, Spinner, cx } from '../components/ui';

function SiteModal({ existing, onClose, onSaved }: {
  existing?: Site;
  onClose: () => void;
  onSaved: (site: Site) => void;
}) {
  const { toast } = useAppActions();
  const [name, setName] = useState(existing?.name ?? '');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const clean = name.trim();
    if (!clean) { setError('Site name is required.'); return; }
    setSaving(true);
    try {
      const res = existing
        ? await apiPatch<{ site: Site }>(`/api/sites/${existing.id}`, { name: clean })
        : await apiPost<{ site: Site }>('/api/sites', { name: clean });
      toast(existing ? 'Site updated.' : 'Site added.', 'success');
      onSaved(res.site);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save the site.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal
      open
      onClose={() => { if (!saving) onClose(); }}
      title={existing ? 'Edit site' : 'Add site'}
      subtitle={existing ? 'Rename this site. Assets keep their assignment.' : 'Create a site that assets can be assigned to.'}
      icon={<MapPin size={20} />}
      size="sm"
    >
      <form className="scan-form" onSubmit={submit} noValidate>
        <Field label="Site name" required hint="Use a name your team knows, such as a building, office or data center.">
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} placeholder="e.g. Denver DC" autoFocus />
        </Field>
        {error && <div className="form-error" role="alert"><X size={15} /> {error}</div>}
        <div className="scan-form__actions">
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={saving}>Cancel</button>
          <button type="submit" className="btn btn--primary" disabled={saving}>
            {saving ? <><Spinner size={15} /> Saving…</> : <><MapPin size={15} /> {existing ? 'Save site' : 'Add site'}</>}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function PersonModal({ existing, onClose, onSaved }: {
  existing?: Person;
  onClose: () => void;
  onSaved: (person: Person) => void;
}) {
  const { toast } = useAppActions();
  const [name, setName] = useState(existing?.name ?? '');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const clean = name.trim();
    if (!clean) { setError('Person name is required.'); return; }
    setSaving(true);
    try {
      const res = existing
        ? await apiPatch<{ person: Person }>(`/api/people/${existing.id}`, { name: clean })
        : await apiPost<{ person: Person }>('/api/people', { name: clean });
      toast(existing ? 'Person updated.' : 'Person added.', 'success');
      onSaved(res.person);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save the person.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal
      open
      onClose={() => { if (!saving) onClose(); }}
      title={existing ? 'Edit person' : 'Add person'}
      subtitle={existing ? 'Rename this person. Assets assigned to them are updated.' : 'Add a person or team for the Assigned to list on assets.'}
      icon={<UserRound size={20} />}
      size="sm"
    >
      <form className="scan-form" onSubmit={submit} noValidate>
        <Field label="Name" required hint="Enter a person or team name. It will appear as a suggestion in Assigned to.">
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={120} placeholder="e.g. Dana Smith or IT Support" autoFocus />
        </Field>
        {error && <div className="form-error" role="alert"><X size={15} /> {error}</div>}
        <div className="scan-form__actions">
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={saving}>Cancel</button>
          <button type="submit" className="btn btn--primary" disabled={saving}>
            {saving ? <><Spinner size={15} /> Saving…</> : <><UserRound size={15} /> {existing ? 'Save person' : 'Add person'}</>}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export function Settings() {
  const { toast } = useAppActions();
  const [sites, setSites] = useState<Site[]>([]);
  const [people, setPeople] = useState<Person[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [siteModal, setSiteModal] = useState<{ open: boolean; existing?: Site; key: number }>({ open: false, key: 0 });
  const [deleting, setDeleting] = useState<Site | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [personModal, setPersonModal] = useState<{ open: boolean; existing?: Person; key: number }>({ open: false, key: 0 });
  const [deletingPerson, setDeletingPerson] = useState<Person | null>(null);
  const [deletePersonBusy, setDeletePersonBusy] = useState(false);
  const [deletePersonError, setDeletePersonError] = useState<string | null>(null);

  const load = useCallback(() => {
    setError(null);
    Promise.all([
      apiGet<{ items: Site[] }>('/api/sites'),
      apiGet<{ items: Person[] }>('/api/people'),
    ])
      .then(([siteRes, peopleRes]) => {
        setSites(siteRes.items);
        setPeople(peopleRes.items);
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Could not load settings.'))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function removeSite() {
    if (!deleting) return;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await apiDelete(`/api/sites/${deleting.id}`);
      toast('Site deleted.', 'success');
      setDeleting(null);
      load();
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not delete the site.';
      setDeleteError(message);
      toast(message, 'error');
    } finally {
      setDeleteBusy(false);
    }
  }

  async function removePerson() {
    if (!deletingPerson) return;
    setDeletePersonBusy(true);
    setDeletePersonError(null);
    try {
      await apiDelete(`/api/people/${deletingPerson.id}`);
      toast('Person deleted.', 'success');
      setDeletingPerson(null);
      load();
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not delete the person.';
      setDeletePersonError(message);
      toast(message, 'error');
    } finally {
      setDeletePersonBusy(false);
    }
  }

  if (loading && sites.length === 0 && people.length === 0) return <PageSkeleton rows={3} />;

  const assigned = sites.reduce((sum, site) => sum + site.assetCount, 0);

  return (
    <div className="page-stack settings-page">
      <div className="page-head">
        <div>
          <div className="eyebrow">Settings <span className="eyebrow__sep">/</span> Workspace</div>
          <h1>Settings</h1>
          <p className="page-sub">Define the sites and people your organization uses. Then pick them on each asset.</p>
        </div>
        <div className="page-head__actions">
          <button type="button" className="btn btn--secondary" onClick={() => setPersonModal((prev) => ({ open: true, key: prev.key + 1 }))}>
            <UserRound size={16} /> Add person
          </button>
          <button type="button" className="btn btn--primary" onClick={() => setSiteModal((prev) => ({ open: true, key: prev.key + 1 }))}>
            <Plus size={16} /> Add site
          </button>
        </div>
      </div>

      {error && <InlineNotice tone="error">{error} <button className="link-btn" onClick={load}>Try again</button></InlineNotice>}

      <div className="access-summary">
        <div className="integration-summary__item"><MapPin size={16} /><span><b>{pluralize(sites.length, 'site')}</b> defined</span></div>
        <div className="integration-summary__item"><Boxes size={16} /><span><b>{pluralize(assigned, 'asset')}</b> assigned</span></div>
        <div className="integration-summary__item"><Users size={16} /><span><b>{pluralize(people.length, 'person')}</b> defined</span></div>
      </div>

      <section>
        <div className="section-head">
          <div>
            <h2 className="section-title">Sites</h2>
            <p className="page-sub">People with permission to edit assets can pick a site from this list in the Ownership &amp; context card.</p>
          </div>
        </div>
        <div className="card table-card">
          {sites.length === 0 ? (
            <EmptyState
              icon={<MapPin size={28} />}
              title="No sites yet"
              description="Add a site for each building, office or data center. Then you can assign assets to it."
              action={(
                <button type="button" className="btn btn--primary" onClick={() => setSiteModal((prev) => ({ open: true, key: prev.key + 1 }))}>
                  <Plus size={15} /> Add your first site
                </button>
              )}
            />
          ) : (
            <>
              <div className="table-scroll">
                <table className="data-table sites-table">
                  <thead>
                    <tr>
                      <th>Site</th>
                      <th>Assigned assets</th>
                      <th>Last updated</th>
                      <th aria-label="Actions" />
                    </tr>
                  </thead>
                  <tbody>
                    {sites.map((site) => (
                      <tr key={site.id}>
                        <td>
                          <div className="site-cell">
                            <span className="site-cell__icon"><MapPin size={15} /></span>
                            <div><strong>{site.name}</strong><small>Site</small></div>
                          </div>
                        </td>
                        <td><span className={cx('pill', site.assetCount > 0 ? 'pill--info' : 'pill--neutral')}>{pluralize(site.assetCount, 'asset')}</span></td>
                        <td><span className="time-cell" title={formatDateTime(site.updatedAt)}>{timeAgo(site.updatedAt)}</span></td>
                        <td>
                          <div className="row-actions">
                            <button
                              type="button"
                              className="icon-btn icon-btn--sm"
                              onClick={() => setSiteModal((prev) => ({ open: true, existing: site, key: prev.key + 1 }))}
                              aria-label={`Edit ${site.name}`}
                              title="Edit site"
                            >
                              <Pencil size={14} />
                            </button>
                            <button
                              type="button"
                              className="icon-btn icon-btn--sm"
                              onClick={() => { setDeleteError(null); setDeleting(site); }}
                              disabled={site.assetCount > 0}
                              aria-label={`Delete ${site.name}`}
                              title={site.assetCount > 0 ? `Assigned to ${pluralize(site.assetCount, 'asset')}. Move those assets before deleting.` : 'Delete site'}
                            >
                              <Trash2 size={14} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="table-foot">
                <span className="table-foot__info">Sites are available in the Site dropdown on each asset.</span>
                <span className="table-foot__hint">A site can be deleted after its assets are moved to another site or unassigned.</span>
              </div>
            </>
          )}
        </div>
      </section>

      <section>
        <div className="section-head">
          <div>
            <h2 className="section-title">People</h2>
            <p className="page-sub">These names suggest choices in the Assigned to field on each asset and in the Add asset manually form.</p>
          </div>
        </div>
        <div className="card table-card">
          {people.length === 0 ? (
            <EmptyState
              icon={<Users size={28} />}
              title="No people yet"
              description="Add people or teams so Assigned to has a ready list of names."
              action={(
                <button type="button" className="btn btn--primary" onClick={() => setPersonModal((prev) => ({ open: true, key: prev.key + 1 }))}>
                  <Plus size={15} /> Add your first person
                </button>
              )}
            />
          ) : (
            <>
              <div className="table-scroll">
                <table className="data-table sites-table">
                  <thead>
                    <tr>
                      <th>Person or team</th>
                      <th>Assigned assets</th>
                      <th>Last updated</th>
                      <th aria-label="Actions" />
                    </tr>
                  </thead>
                  <tbody>
                    {people.map((person) => (
                      <tr key={person.id}>
                        <td>
                          <div className="site-cell">
                            <span className="site-cell__icon"><UserRound size={15} /></span>
                            <div><strong>{person.name}</strong><small>Person</small></div>
                          </div>
                        </td>
                        <td><span className={cx('pill', person.assetCount > 0 ? 'pill--info' : 'pill--neutral')}>{pluralize(person.assetCount, 'asset')}</span></td>
                        <td><span className="time-cell" title={formatDateTime(person.updatedAt)}>{timeAgo(person.updatedAt)}</span></td>
                        <td>
                          <div className="row-actions">
                            <button
                              type="button"
                              className="icon-btn icon-btn--sm"
                              onClick={() => setPersonModal((prev) => ({ open: true, existing: person, key: prev.key + 1 }))}
                              aria-label={`Edit ${person.name}`}
                              title="Edit person"
                            >
                              <Pencil size={14} />
                            </button>
                            <button
                              type="button"
                              className="icon-btn icon-btn--sm"
                              onClick={() => { setDeletePersonError(null); setDeletingPerson(person); }}
                              aria-label={`Delete ${person.name}`}
                              title="Delete person"
                            >
                              <Trash2 size={14} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="table-foot">
                <span className="table-foot__info">Names appear as suggestions in the Assigned to field on each asset.</span>
                <span className="table-foot__hint">Deleting a person removes the suggestion only. Assets keep their current Assigned to value.</span>
              </div>
            </>
          )}
        </div>
      </section>

      {siteModal.open && (
        <SiteModal
          key={siteModal.key}
          existing={siteModal.existing}
          onClose={() => setSiteModal((prev) => ({ ...prev, open: false }))}
          onSaved={() => {
            setSiteModal((prev) => ({ ...prev, open: false }));
            load();
          }}
        />
      )}

      {personModal.open && (
        <PersonModal
          key={personModal.key}
          existing={personModal.existing}
          onClose={() => setPersonModal((prev) => ({ ...prev, open: false }))}
          onSaved={() => {
            setPersonModal((prev) => ({ ...prev, open: false }));
            load();
          }}
        />
      )}

      <ConfirmDialog
        open={!!deleting}
        onClose={() => { if (!deleteBusy) { setDeleting(null); setDeleteError(null); } }}
        title={`Delete ${deleting?.name ?? 'site'}?`}
        subtitle="This removes the site from the Sites list."
        icon={<Trash2 size={20} />}
        confirmIcon={<Trash2 size={14} />}
        confirmLabel="Delete site"
        busyLabel="Deleting…"
        busy={deleteBusy}
        error={deleteError}
        onConfirm={() => { void removeSite(); }}
      >
        <p>No assets are assigned to this site. After you delete it, it will no longer appear in the Site dropdown.</p>
      </ConfirmDialog>

      <ConfirmDialog
        open={!!deletingPerson}
        onClose={() => { if (!deletePersonBusy) { setDeletingPerson(null); setDeletePersonError(null); } }}
        title={`Delete ${deletingPerson?.name ?? 'person'}?`}
        subtitle="This removes the person from the People list."
        icon={<Trash2 size={20} />}
        confirmIcon={<Trash2 size={14} />}
        confirmLabel="Delete person"
        busyLabel="Deleting…"
        busy={deletePersonBusy}
        error={deletePersonError}
        onConfirm={() => { void removePerson(); }}
      >
        <p>Assets keep their current Assigned to value. The name will no longer appear as a suggestion in Assigned to.</p>
      </ConfirmDialog>
    </div>
  );
}
