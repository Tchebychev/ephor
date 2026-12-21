import { useId, useState } from "react";
import { Plus, Trash2 } from "lucide-react";

const MAX_PROJECT_TAGS = 50;
const MAX_TAG_KEY_LENGTH = 64;
const MAX_TAG_VALUE_LENGTH = 256;

export function ProjectTagEditor({
  tags,
  availableKeys,
  onChange,
}: {
  tags: Record<string, string>;
  availableKeys: string[];
  onChange: (tags: Record<string, string>) => void;
}) {
  const listId = useId();
  const [newKey, setNewKey] = useState("");
  const [newValue, setNewValue] = useState("");
  const [error, setError] = useState<string | null>(null);
  const keySuggestions = [...new Set([...availableKeys, ...Object.keys(tags)])].sort();
  const entries = Object.entries(tags).sort(([left], [right]) => left.localeCompare(right));

  function addTag() {
    const key = newKey.trim();
    const value = newValue.trim();

    if (!key || Array.from(key).length > MAX_TAG_KEY_LENGTH) {
      setError(`La clé doit contenir de 1 à ${MAX_TAG_KEY_LENGTH} caractères.`);
      return;
    }
    if (!value || Array.from(value).length > MAX_TAG_VALUE_LENGTH) {
      setError(`La valeur doit contenir de 1 à ${MAX_TAG_VALUE_LENGTH} caractères.`);
      return;
    }
    if (!Object.prototype.hasOwnProperty.call(tags, key) && entries.length >= MAX_PROJECT_TAGS) {
      setError(`Un projet ne peut pas avoir plus de ${MAX_PROJECT_TAGS} tags.`);
      return;
    }

    onChange({ ...tags, [key]: value });
    setNewKey("");
    setNewValue("");
    setError(null);
  }

  return (
    <fieldset className="cc-project-tag-editor">
      <legend>Tags du projet</legend>
      <p className="cc-project-tag-help">
        Les clés utilisées dans l’organisation sont proposées; vous pouvez aussi en saisir une nouvelle.
      </p>
      {entries.length === 0 ? (
        <p className="cc-project-tag-empty">Aucun tag défini.</p>
      ) : (
        <ul className="cc-project-tag-list" aria-label="Tags actuels du projet">
          {entries.map(([key, value], index) => {
            const valueId = `${listId}-value-${index}`;
            return (
            <li key={key} data-testid={`project-tag-row-${key}`}>
              <span className="font-mono cc-project-tag-key">{key}</span>
              <label className="sr-only" htmlFor={valueId}>
                Valeur du tag {key}
              </label>
              <input
                id={valueId}
                className="cc-input"
                value={value}
                onChange={(event) => onChange({ ...tags, [key]: event.target.value })}
              />
              <button
                type="button"
                className="cc-btn cc-btn-danger cc-project-tag-remove"
                aria-label={`Supprimer le tag ${key}`}
                onClick={() => {
                  const next = { ...tags };
                  delete next[key];
                  onChange(next);
                }}
              >
                <Trash2 size={12} aria-hidden="true" />
              </button>
            </li>
            );
          })}
        </ul>
      )}
      <div className="cc-project-tag-add">
        <label>
          <span>Clé</span>
          <input
            className="cc-input font-mono"
            data-testid="project-tag-key-input"
            list={listId}
            value={newKey}
            onChange={(event) => setNewKey(event.target.value)}
          />
          <datalist id={listId} data-testid="project-tag-key-list">
            {keySuggestions.map((key) => (
              <option key={key} value={key} />
            ))}
          </datalist>
        </label>
        <label>
          <span>Valeur</span>
          <input
            className="cc-input"
            data-testid="project-tag-value-input"
            value={newValue}
            onChange={(event) => setNewValue(event.target.value)}
          />
        </label>
        <button type="button" className="cc-btn" data-testid="add-project-tag-btn" onClick={addTag}>
          <Plus size={12} aria-hidden="true" /> Ajouter le tag
        </button>
      </div>
      {error && <p className="cc-project-tag-error" role="alert">{error}</p>}
    </fieldset>
  );
}
