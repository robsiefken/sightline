import { useEffect, useState, type FormEvent } from 'react';
import { Check, Layers, Pencil, Plus, Trash2, X } from 'lucide-react';
import type { Category } from '../../shared/types';
import { apiDelete, apiGet, apiPatch, apiPost, pluralize } from '../lib/api';
import { InlineNotice, Modal } from './ui';

export function CategoryManagerModal({ categories, onClose, onChanged }: {
  categories: Category[];
  onClose: () => void;
  onChanged: (items: Category[]) => void;
}) {
  const [items, setItems] = useState(categories);
  const [newName, setNewName] = useState('');
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editName, setEditName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function refresh(): Promise<void> {
    const res = await apiGet<{ items: Category[] }>('/api/categories');
    setItems(res.items);
    onChanged(res.items);
  }

  useEffect(() => {
    let active = true;
    apiGet<{ items: Category[] }>('/api/categories')
      .then((res) => {
        if (!active) return;
        setItems(res.items);
        onChanged(res.items);
      })
      .catch(() => undefined);
    return () => { active = false; };
    // Load fresh asset counts when the dialog opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function run(action: () => Promise<unknown>): Promise<void> {
    setBusy(true);
    setError(null);
    try {
      await action();
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not save the category.');
    } finally {
      setBusy(false);
    }
  }

  function addCategory(e: FormEvent) {
    e.preventDefault();
    const name = newName.trim();
    if (!name) return;
    void run(async () => {
      await apiPost('/api/categories', { name });
      setNewName('');
    });
  }

  function startEdit(category: Category) {
    setEditingId(category.id);
    setEditName(category.name);
    setError(null);
  }

  function saveEdit(e: FormEvent, category: Category) {
    e.preventDefault();
    const name = editName.trim();
    if (!name) return;
    void run(async () => {
      await apiPatch(`/api/categories/${category.id}`, { name });
      setEditingId(null);
    });
  }

  function removeCategory(category: Category) {
    void run(async () => {
      await apiDelete(`/api/categories/${category.id}`);
      if (editingId === category.id) setEditingId(null);
    });
  }

  return (
    <Modal
      open
      onClose={() => { if (!busy) onClose(); }}
      title="Categories"
      subtitle="Categories group assets in the Assets list and on each asset page."
      icon={<Layers size={20} />}
      size="sm"
    >
      {error && <InlineNotice tone="error">{error}</InlineNotice>}
      <form className="category-add" onSubmit={addCategory}>
        <input
          className="input"
          value={newName}
          onChange={(e) => setNewName(e.target.value)}
          placeholder="New category name"
          aria-label="New category name"
          maxLength={60}
        />
        <button type="submit" className="btn btn--primary" disabled={busy || !newName.trim()}><Plus size={14} /> Add</button>
      </form>
      <div className="category-manage-list">
        {items.map((category) => (
          <div className="category-manage-row" key={category.id}>
            {editingId === category.id ? (
              <form className="category-edit-form" onSubmit={(e) => saveEdit(e, category)}>
                <input
                  className="input input--sm"
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  aria-label={`Rename ${category.name}`}
                  maxLength={60}
                  autoFocus
                />
                <button type="submit" className="icon-btn icon-btn--sm" disabled={busy || !editName.trim()} aria-label="Save name" title="Save name"><Check size={14} /></button>
                <button type="button" className="icon-btn icon-btn--sm" onClick={() => setEditingId(null)} disabled={busy} aria-label="Cancel rename" title="Cancel"><X size={14} /></button>
              </form>
            ) : (
              <>
                <div className="category-manage-name">
                  <strong>{category.name}</strong>
                  <small>{category.builtIn ? 'Built-in' : 'Custom'} · {pluralize(category.assetCount, 'asset')}</small>
                </div>
                <div className="row-actions">
                  <button type="button" className="icon-btn icon-btn--sm" onClick={() => startEdit(category)} disabled={busy} aria-label={`Rename ${category.name}`} title="Rename category"><Pencil size={14} /></button>
                  <button
                    type="button"
                    className="icon-btn icon-btn--sm"
                    onClick={() => removeCategory(category)}
                    disabled={busy || category.builtIn || category.assetCount > 0}
                    aria-label={`Delete ${category.name}`}
                    title={category.builtIn
                      ? 'Built-in categories cannot be deleted. Rename it instead.'
                      : category.assetCount > 0
                        ? `Used by ${pluralize(category.assetCount, 'asset')}. Move those assets before deleting it.`
                        : 'Delete category'}
                  >
                    <Trash2 size={14} />
                  </button>
                </div>
              </>
            )}
          </div>
        ))}
      </div>
      <p className="field__hint">Built-in categories can be renamed. A custom category can be deleted after no assets use it.</p>
    </Modal>
  );
}
