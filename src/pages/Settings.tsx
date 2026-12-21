import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Boxes, Building2, Factory, Layers, MapPin, Pencil, Plus, Trash2, UserRound, Users } from 'lucide-react';
import type { Department, DeviceType, Manufacturer, Person, Site } from '../../shared/types';
import { apiDelete, apiGet, apiPatch, apiPost, formatDateTime, pluralize, timeAgo } from '../lib/api';
import { useAppActions } from '../lib/app-context';
import { scrollModalToTop } from '../lib/modal-scroll';
import { ConfirmDialog, EmptyState, Field, InlineNotice, Modal, PageSkeleton, Spinner, cx } from '../components/ui';

type EntityKind = 'site' | 'person' | 'department' | 'manufacturer' | 'deviceType';

interface EntityMeta {
  endpoint: string;
  payloadKey: 'name' | 'label';
  singular: string;
  addLabel: string;
  addFirstLabel: string;
  fieldLabel: string;
  fieldHint: string;
  placeholder: string;
  maxLength: number;
  emptyError: string;
  modalTitleAdd: string;
  modalTitleEdit: string;
  modalSubtitleAdd: string;
  modalSubtitleEdit: string;
  sectionTitle: string;
  sectionSub: string;
  emptyTitle: string;
  emptyDescription: string;
  tableColumn: string;
  summaryLabel: string;
}

const ENTITY_META: Record<EntityKind, EntityMeta> = {
  site: {
    endpoint: '/api/sites', payloadKey: 'name', singular: 'site', addLabel: 'Add site', addFirstLabel: 'Add your first site',
    fieldLabel: 'Site name', fieldHint: 'Use a name your team knows, such as a building, office or data center.',
    placeholder: 'e.g. Denver DC', maxLength: 80, emptyError: 'Site name is required.',
    modalTitleAdd: 'Add site', modalTitleEdit: 'Edit site',
    modalSubtitleAdd: 'Create a site that assets can be assigned to.', modalSubtitleEdit: 'Rename this site. Assets keep their assignment.',
    sectionTitle: 'Sites', sectionSub: 'People with permission to edit assets can pick a site from this list in the Ownership & context card.',
    emptyTitle: 'No sites yet', emptyDescription: 'Add a site for each building, office or data center. Then you can assign assets to it.',
    tableColumn: 'Site', summaryLabel: 'site',
  },
  person: {
    endpoint: '/api/people', payloadKey: 'name', singular: 'person', addLabel: 'Add person', addFirstLabel: 'Add your first person',
    fieldLabel: 'Name', fieldHint: 'Enter a person or team name. It will appear as a suggestion in Assigned to.',
    placeholder: 'e.g. Dana Smith or IT Support', maxLength: 120, emptyError: 'Person name is required.',
    modalTitleAdd: 'Add person', modalTitleEdit: 'Edit person',
    modalSubtitleAdd: 'Add a person or team for the Assigned to list on assets.', modalSubtitleEdit: 'Rename this person. Assets assigned to them are updated.',
    sectionTitle: 'People', sectionSub: 'These names suggest choices in the Assigned to field on each asset and in the Add asset manually form.',
    emptyTitle: 'No people yet', emptyDescription: 'Add people or teams so Assigned to has a ready list of names.',
    tableColumn: 'Person or team', summaryLabel: 'person',
  },
  department: {
    endpoint: '/api/departments', payloadKey: 'name', singular: 'department', addLabel: 'Add department', addFirstLabel: 'Add your first department',
    fieldLabel: 'Department name', fieldHint: 'Enter a department name. It will appear as a suggestion in Department on assets.',
    placeholder: 'e.g. Finance', maxLength: 120, emptyError: 'Department name is required.',
    modalTitleAdd: 'Add department', modalTitleEdit: 'Edit department',
    modalSubtitleAdd: 'Add a department for the Department field on assets.', modalSubtitleEdit: 'Rename this department. Assets in it are updated.',
    sectionTitle: 'Departments', sectionSub: 'These names suggest choices in the Department field on each asset, in the Add asset manually form and in the Assets filter.',
    emptyTitle: 'No departments yet', emptyDescription: 'Add departments so Department has a ready list of names.',
    tableColumn: 'Department', summaryLabel: 'department',
  },
  manufacturer: {
    endpoint: '/api/manufacturers', payloadKey: 'name', singular: 'manufacturer', addLabel: 'Add manufacturer', addFirstLabel: 'Add your first manufacturer',
    fieldLabel: 'Manufacturer name', fieldHint: 'Enter a manufacturer or vendor name. It will appear as a suggestion in Manufacturer on assets.',
    placeholder: 'e.g. Dell', maxLength: 200, emptyError: 'Manufacturer name is required.',
    modalTitleAdd: 'Add manufacturer', modalTitleEdit: 'Edit manufacturer',
    modalSubtitleAdd: 'Add a manufacturer for the Manufacturer field on assets.', modalSubtitleEdit: 'Rename this manufacturer. Assets from it are updated.',
    sectionTitle: 'Manufacturers', sectionSub: 'These names suggest choices in the Manufacturer field on each asset, in the Add asset manually form and in the Assets filter.',
    emptyTitle: 'No manufacturers yet', emptyDescription: 'Add manufacturers so Manufacturer has a ready list of names.',
    tableColumn: 'Manufacturer', summaryLabel: 'manufacturer',
  },
  deviceType: {
    endpoint: '/api/device-types', payloadKey: 'label', singular: 'device type', addLabel: 'Add device type', addFirstLabel: 'Add your first device type',
    fieldLabel: 'Device type name', fieldHint: 'Enter a name for a kind of device, such as a virtual machine or barcode scanner.',
    placeholder: 'e.g. Virtual machine', maxLength: 60, emptyError: 'Device type name is required.',
    modalTitleAdd: 'Add device type', modalTitleEdit: 'Edit device type',
    modalSubtitleAdd: 'Create a device type that can be picked on assets.', modalSubtitleEdit: 'Rename this device type. Assets keep the same type and show the new name.',
    sectionTitle: 'Device types', sectionSub: 'These types appear in the Type list on each asset and in the Assets filter.',
    emptyTitle: 'No device types yet', emptyDescription: 'Add device types so assets can pick from a list of types.',
    tableColumn: 'Device type', summaryLabel: 'device type',
  },
};

function entityIcon(kind: EntityKind, size = 15) {
  if (kind === 'site') return <MapPin size={size} />;
  if (kind === 'person') return <UserRound size={size} />;
  if (kind === 'department') return <Building2 size={size} />;
  if (kind === 'manufacturer') return <Factory size={size} />;
  return <Layers size={size} />;
}

function EntityModal({ kind, existing, onClose, onSaved }: {
  kind: EntityKind;
  existing?: { id: string; name: string };
  onClose: () => void;
  onSaved: () => void;
}) {
  const meta = ENTITY_META[kind];
  const { toast } = useAppActions();
  const [name, setName] = useState(existing?.name ?? '');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const formRef = useRef<HTMLFormElement>(null);

  function showError(message: string) {
    setError(message);
    scrollModalToTop(formRef.current);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const clean = name.trim();
    if (!clean) { showError(meta.emptyError); return; }
    setSaving(true);
    try {
      const payload = { [meta.payloadKey]: clean };
      if (existing) await apiPatch(`${meta.endpoint}/${existing.id}`, payload);
      else await apiPost(meta.endpoint, payload);
      toast(existing ? `${meta.singular.charAt(0).toUpperCase() + meta.singular.slice(1)} updated.` : `${meta.singular.charAt(0).toUpperCase() + meta.singular.slice(1)} added.`, 'success');
      onSaved();
    } catch (err) {
      showError(err instanceof Error ? err.message : `Could not save the ${meta.singular}.`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal
      open
      onClose={() => { if (!saving) onClose(); }}
      title={existing ? meta.modalTitleEdit : meta.modalTitleAdd}
      subtitle={existing ? meta.modalSubtitleEdit : meta.modalSubtitleAdd}
      icon={entityIcon(kind, 20)}
      size="sm"
    >
      <form ref={formRef} className="scan-form" onSubmit={submit} noValidate>
        {error && <InlineNotice tone="error">{error}</InlineNotice>}
        <Field label={meta.fieldLabel} required hint={meta.fieldHint}>
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={meta.maxLength} placeholder={meta.placeholder} autoFocus />
        </Field>
        <div className="scan-form__actions">
          <button type="button" className="btn btn--ghost" onClick={onClose} disabled={saving}>Cancel</button>
          <button type="submit" className="btn btn--primary" disabled={saving}>
            {saving ? <><Spinner size={15} /> Saving…</> : <>{entityIcon(kind, 15)} {existing ? `Save ${meta.singular}` : meta.addLabel}</>}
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
  const [departments, setDepartments] = useState<Department[]>([]);
  const [manufacturers, setManufacturers] = useState<Manufacturer[]>([]);
  const [deviceTypes, setDeviceTypes] = useState<DeviceType[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [modal, setModal] = useState<{ open: boolean; kind: EntityKind; existing?: { id: string; name: string }; key: number }>({ open: false, kind: 'site', key: 0 });
  const [deleting, setDeleting] = useState<{ kind: EntityKind; id: string; name: string } | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const load = useCallback(() => {
    setError(null);
    Promise.all([
      apiGet<{ items: Site[] }>('/api/sites'),
      apiGet<{ items: Person[] }>('/api/people'),
      apiGet<{ items: Department[] }>('/api/departments'),
      apiGet<{ items: Manufacturer[] }>('/api/manufacturers'),
      apiGet<{ items: DeviceType[] }>('/api/device-types'),
    ])
      .then(([siteRes, peopleRes, departmentRes, manufacturerRes, typeRes]) => {
        setSites(siteRes.items);
        setPeople(peopleRes.items);
        setDepartments(departmentRes.items);
        setManufacturers(manufacturerRes.items);
        setDeviceTypes(typeRes.items);
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Could not load settings.'))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  function openModal(kind: EntityKind, existing?: { id: string; name: string }) {
    setModal((prev) => ({ open: true, kind, existing, key: prev.key + 1 }));
  }

  async function removeEntity() {
    if (!deleting) return;
    const meta = ENTITY_META[deleting.kind];
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await apiDelete(`${meta.endpoint}/${deleting.id}`);
      toast(`${meta.singular.charAt(0).toUpperCase() + meta.singular.slice(1)} deleted.`, 'success');
      setDeleting(null);
      load();
    } catch (err) {
      const message = err instanceof Error ? err.message : `Could not delete the ${meta.singular}.`;
      setDeleteError(message);
      toast(message, 'error');
    } finally {
      setDeleteBusy(false);
    }
  }

  if (loading && sites.length === 0 && people.length === 0 && departments.length === 0 && manufacturers.length === 0 && deviceTypes.length === 0) return <PageSkeleton rows={3} />;

  const assigned = sites.reduce((sum, site) => sum + site.assetCount, 0);
  const deleteMeta = deleting ? ENTITY_META[deleting.kind] : null;
  const deleteUsesAssets = deleting?.kind === 'site' || deleting?.kind === 'deviceType';

  return (
    <div className="page-stack settings-page">
      <div className="page-head">
        <div>
          <div className="eyebrow">Settings <span className="eyebrow__sep">/</span> Workspace</div>
          <h1>Settings</h1>
          <p className="page-sub">Define the sites, people, departments, manufacturers and device types your organization uses. Then pick them on each asset.</p>
        </div>
        <div className="page-head__actions">
          <button type="button" className="btn btn--secondary" onClick={() => openModal('department')}>
            <Building2 size={16} /> Add department
          </button>
          <button type="button" className="btn btn--secondary" onClick={() => openModal('manufacturer')}>
            <Factory size={16} /> Add manufacturer
          </button>
          <button type="button" className="btn btn--secondary" onClick={() => openModal('deviceType')}>
            <Layers size={16} /> Add device type
          </button>
          <button type="button" className="btn btn--primary" onClick={() => openModal('site')}>
            <Plus size={16} /> Add site
          </button>
        </div>
      </div>

      {error && <InlineNotice tone="error">{error} <button className="link-btn" onClick={load}>Try again</button></InlineNotice>}

      <div className="access-summary">
        <div className="integration-summary__item"><MapPin size={16} /><span><b>{pluralize(sites.length, 'site')}</b> defined</span></div>
        <div className="integration-summary__item"><Boxes size={16} /><span><b>{pluralize(assigned, 'asset')}</b> assigned</span></div>
        <div className="integration-summary__item"><UserRound size={16} /><span><b>{pluralize(people.length, 'person')}</b> defined</span></div>
        <div className="integration-summary__item"><Building2 size={16} /><span><b>{pluralize(departments.length, 'department')}</b> defined</span></div>
        <div className="integration-summary__item"><Factory size={16} /><span><b>{pluralize(manufacturers.length, 'manufacturer')}</b> defined</span></div>
        <div className="integration-summary__item"><Layers size={16} /><span><b>{pluralize(deviceTypes.length, 'device type')}</b> defined</span></div>
      </div>

      <section>
        <div className="section-head">
          <div>
            <h2 className="section-title">Sites</h2>
            <p className="page-sub">{ENTITY_META.site.sectionSub}</p>
          </div>
        </div>
        <div className="card table-card">
          {sites.length === 0 ? (
            <EmptyState
              icon={<MapPin size={28} />}
              title="No sites yet"
              description={ENTITY_META.site.emptyDescription}
              action={<button type="button" className="btn btn--primary" onClick={() => openModal('site')}><Plus size={15} /> Add your first site</button>}
            />
          ) : (
            <>
              <div className="table-scroll">
                <table className="data-table sites-table">
                  <thead>
                    <tr><th>Site</th><th>Assigned assets</th><th>Last updated</th><th aria-label="Actions" /></tr>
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
                            <button type="button" className="icon-btn icon-btn--sm" onClick={() => openModal('site', { id: site.id, name: site.name })} aria-label={`Edit ${site.name}`} title="Edit site"><Pencil size={14} /></button>
                            <button
                              type="button"
                              className="icon-btn icon-btn--sm"
                              onClick={() => { setDeleteError(null); setDeleting({ kind: 'site', id: site.id, name: site.name }); }}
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
            <p className="page-sub">{ENTITY_META.person.sectionSub}</p>
          </div>
          <button type="button" className="btn btn--secondary btn--sm" onClick={() => openModal('person')}><Plus size={14} /> Add person</button>
        </div>
        <div className="card table-card">
          {people.length === 0 ? (
            <EmptyState
              icon={<Users size={28} />}
              title="No people yet"
              description={ENTITY_META.person.emptyDescription}
              action={<button type="button" className="btn btn--primary" onClick={() => openModal('person')}><Plus size={15} /> Add your first person</button>}
            />
          ) : (
            <>
              <div className="table-scroll">
                <table className="data-table sites-table">
                  <thead>
                    <tr><th>Person or team</th><th>Assigned assets</th><th>Last updated</th><th aria-label="Actions" /></tr>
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
                            <button type="button" className="icon-btn icon-btn--sm" onClick={() => openModal('person', { id: person.id, name: person.name })} aria-label={`Edit ${person.name}`} title="Edit person"><Pencil size={14} /></button>
                            <button type="button" className="icon-btn icon-btn--sm" onClick={() => { setDeleteError(null); setDeleting({ kind: 'person', id: person.id, name: person.name }); }} aria-label={`Delete ${person.name}`} title="Delete person"><Trash2 size={14} /></button>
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

      <section>
        <div className="section-head">
          <div>
            <h2 className="section-title">Departments</h2>
            <p className="page-sub">{ENTITY_META.department.sectionSub}</p>
          </div>
          <button type="button" className="btn btn--secondary btn--sm" onClick={() => openModal('department')}><Plus size={14} /> Add department</button>
        </div>
        <div className="card table-card">
          {departments.length === 0 ? (
            <EmptyState
              icon={<Building2 size={28} />}
              title="No departments yet"
              description={ENTITY_META.department.emptyDescription}
              action={<button type="button" className="btn btn--primary" onClick={() => openModal('department')}><Plus size={15} /> Add your first department</button>}
            />
          ) : (
            <>
              <div className="table-scroll">
                <table className="data-table sites-table">
                  <thead>
                    <tr><th>Department</th><th>Assigned assets</th><th>Last updated</th><th aria-label="Actions" /></tr>
                  </thead>
                  <tbody>
                    {departments.map((department) => (
                      <tr key={department.id}>
                        <td>
                          <div className="site-cell">
                            <span className="site-cell__icon"><Building2 size={15} /></span>
                            <div><strong>{department.name}</strong><small>Department</small></div>
                          </div>
                        </td>
                        <td><span className={cx('pill', department.assetCount > 0 ? 'pill--info' : 'pill--neutral')}>{pluralize(department.assetCount, 'asset')}</span></td>
                        <td><span className="time-cell" title={formatDateTime(department.updatedAt)}>{timeAgo(department.updatedAt)}</span></td>
                        <td>
                          <div className="row-actions">
                            <button type="button" className="icon-btn icon-btn--sm" onClick={() => openModal('department', { id: department.id, name: department.name })} aria-label={`Edit ${department.name}`} title="Edit department"><Pencil size={14} /></button>
                            <button type="button" className="icon-btn icon-btn--sm" onClick={() => { setDeleteError(null); setDeleting({ kind: 'department', id: department.id, name: department.name }); }} aria-label={`Delete ${department.name}`} title="Delete department"><Trash2 size={14} /></button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="table-foot">
                <span className="table-foot__info">Names appear as suggestions in the Department field on each asset.</span>
                <span className="table-foot__hint">Deleting a department removes the suggestion only. Assets keep their current Department value.</span>
              </div>
            </>
          )}
        </div>
      </section>

      <section>
        <div className="section-head">
          <div>
            <h2 className="section-title">Manufacturers</h2>
            <p className="page-sub">{ENTITY_META.manufacturer.sectionSub}</p>
          </div>
          <button type="button" className="btn btn--secondary btn--sm" onClick={() => openModal('manufacturer')}><Plus size={14} /> Add manufacturer</button>
        </div>
        <div className="card table-card">
          {manufacturers.length === 0 ? (
            <EmptyState
              icon={<Factory size={28} />}
              title="No manufacturers yet"
              description={ENTITY_META.manufacturer.emptyDescription}
              action={<button type="button" className="btn btn--primary" onClick={() => openModal('manufacturer')}><Plus size={15} /> Add your first manufacturer</button>}
            />
          ) : (
            <>
              <div className="table-scroll">
                <table className="data-table sites-table">
                  <thead>
                    <tr><th>Manufacturer</th><th>Assigned assets</th><th>Last updated</th><th aria-label="Actions" /></tr>
                  </thead>
                  <tbody>
                    {manufacturers.map((manufacturer) => (
                      <tr key={manufacturer.id}>
                        <td>
                          <div className="site-cell">
                            <span className="site-cell__icon"><Factory size={15} /></span>
                            <div><strong>{manufacturer.name}</strong><small>Manufacturer</small></div>
                          </div>
                        </td>
                        <td><span className={cx('pill', manufacturer.assetCount > 0 ? 'pill--info' : 'pill--neutral')}>{pluralize(manufacturer.assetCount, 'asset')}</span></td>
                        <td><span className="time-cell" title={formatDateTime(manufacturer.updatedAt)}>{timeAgo(manufacturer.updatedAt)}</span></td>
                        <td>
                          <div className="row-actions">
                            <button type="button" className="icon-btn icon-btn--sm" onClick={() => openModal('manufacturer', { id: manufacturer.id, name: manufacturer.name })} aria-label={`Edit ${manufacturer.name}`} title="Edit manufacturer"><Pencil size={14} /></button>
                            <button type="button" className="icon-btn icon-btn--sm" onClick={() => { setDeleteError(null); setDeleting({ kind: 'manufacturer', id: manufacturer.id, name: manufacturer.name }); }} aria-label={`Delete ${manufacturer.name}`} title="Delete manufacturer"><Trash2 size={14} /></button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="table-foot">
                <span className="table-foot__info">Names appear as suggestions in the Manufacturer field on each asset and in the Assets filter.</span>
                <span className="table-foot__hint">Deleting a manufacturer removes the suggestion only. Assets keep their current Manufacturer value.</span>
              </div>
            </>
          )}
        </div>
      </section>

      <section>
        <div className="section-head">
          <div>
            <h2 className="section-title">Device types</h2>
            <p className="page-sub">{ENTITY_META.deviceType.sectionSub}</p>
          </div>
          <button type="button" className="btn btn--secondary btn--sm" onClick={() => openModal('deviceType')}><Plus size={14} /> Add device type</button>
        </div>
        <div className="card table-card">
          {deviceTypes.length === 0 ? (
            <EmptyState
              icon={<Layers size={28} />}
              title="No device types yet"
              description={ENTITY_META.deviceType.emptyDescription}
              action={<button type="button" className="btn btn--primary" onClick={() => openModal('deviceType')}><Plus size={15} /> Add your first device type</button>}
            />
          ) : (
            <>
              <div className="table-scroll">
                <table className="data-table sites-table">
                  <thead>
                    <tr><th>Device type</th><th>Kind</th><th>Assigned assets</th><th>Last updated</th><th aria-label="Actions" /></tr>
                  </thead>
                  <tbody>
                    {deviceTypes.map((type) => (
                      <tr key={type.id}>
                        <td>
                          <div className="site-cell">
                            <span className="site-cell__icon"><Layers size={15} /></span>
                            <div><strong>{type.label}</strong><small>{type.key}</small></div>
                          </div>
                        </td>
                        <td><span className={cx('pill', type.builtIn ? 'pill--neutral' : 'pill--info')}>{type.builtIn ? 'Built-in' : 'Custom'}</span></td>
                        <td><span className={cx('pill', type.assetCount > 0 ? 'pill--info' : 'pill--neutral')}>{pluralize(type.assetCount, 'asset')}</span></td>
                        <td><span className="time-cell" title={formatDateTime(type.updatedAt)}>{timeAgo(type.updatedAt)}</span></td>
                        <td>
                          <div className="row-actions">
                            <button type="button" className="icon-btn icon-btn--sm" onClick={() => openModal('deviceType', { id: type.id, name: type.label })} aria-label={`Edit ${type.label}`} title="Edit device type"><Pencil size={14} /></button>
                            <button
                              type="button"
                              className="icon-btn icon-btn--sm"
                              onClick={() => { setDeleteError(null); setDeleting({ kind: 'deviceType', id: type.id, name: type.label }); }}
                              disabled={type.builtIn || type.assetCount > 0}
                              aria-label={`Delete ${type.label}`}
                              title={type.builtIn ? 'Built-in device types cannot be deleted. Rename it instead.' : type.assetCount > 0 ? `Used by ${pluralize(type.assetCount, 'asset')}. Reassign those assets before deleting.` : 'Delete device type'}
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
                <span className="table-foot__info">Device types appear in the Type list on assets and in the Assets filter.</span>
                <span className="table-foot__hint">Built-in names can be changed. A custom device type can be deleted after no assets use it.</span>
              </div>
            </>
          )}
        </div>
      </section>

      {modal.open && (
        <EntityModal
          key={modal.key}
          kind={modal.kind}
          existing={modal.existing}
          onClose={() => setModal((prev) => ({ ...prev, open: false }))}
          onSaved={() => {
            setModal((prev) => ({ ...prev, open: false }));
            load();
          }}
        />
      )}

      <ConfirmDialog
        open={!!deleting}
        onClose={() => { if (!deleteBusy) { setDeleting(null); setDeleteError(null); } }}
        title={`Delete ${deleting?.name ?? 'item'}?`}
        subtitle={deleteMeta ? `This removes the ${deleteMeta.singular} from the list.` : undefined}
        icon={<Trash2 size={20} />}
        confirmIcon={<Trash2 size={14} />}
        confirmLabel={deleteMeta ? `Delete ${deleteMeta.singular}` : 'Delete'}
        busyLabel="Deleting…"
        busy={deleteBusy}
        error={deleteError}
        onConfirm={() => { void removeEntity(); }}
      >
        {deleting?.kind === 'site' && <p>No assets are assigned to this site. After you delete it, it will no longer appear in the Site dropdown.</p>}
        {deleting?.kind === 'person' && <p>Assets keep their current Assigned to value. The name will no longer appear as a suggestion in Assigned to.</p>}
        {deleting?.kind === 'department' && <p>Assets keep their current Department value. The name will no longer appear as a suggestion in Department.</p>}
        {deleting?.kind === 'manufacturer' && <p>Assets keep their current Manufacturer value. The name will no longer appear as a suggestion in Manufacturer.</p>}
        {deleting?.kind === 'deviceType' && <p>No assets use this device type. After you delete it, it will no longer appear in Type lists.</p>}
        {deleteUsesAssets && <span className="sr-only">Items in use cannot be deleted.</span>}
      </ConfirmDialog>
    </div>
  );
}
