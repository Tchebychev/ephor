import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Check } from "lucide-react";

export interface WizardStep {
  label: string;
  heading: string;
  help: ReactNode;
  fields: ReactNode;
  validate?: () => boolean;
}

export interface AdminWizardProps {
  title: string;
  steps: readonly [WizardStep, ...WizardStep[]];
  saveLabel: string;
  savingLabel?: string;
  saving: boolean;
  onSave: () => void;
  onCancel?: () => void;
  focusOnMount?: boolean;
  feedback?: { kind: "ok" | "err"; text: string; testId?: string } | null;
  testId?: string;
  submitTestId?: string;
}

export function AdminWizard({
  title,
  steps,
  saveLabel,
  savingLabel = "Enregistrement…",
  saving,
  onSave,
  onCancel,
  focusOnMount = false,
  feedback,
  testId,
  submitTestId,
}: AdminWizardProps) {
  const [index, setIndex] = useState(0);
  const step = steps[index];
  const last = index === steps.length - 1;
  const id = useId();
  const headingRef = useRef<HTMLHeadingElement>(null);
  const focusStep = useRef(focusOnMount);

  useEffect(() => {
    if (focusStep.current) {
      headingRef.current?.focus();
      focusStep.current = false;
    }
  }, [index]);

  function goToStep(next: number) {
    focusStep.current = true;
    setIndex(next);
  }

  function submitStep(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving) return;

    // Native `required` accepts whitespace; these fields are trimmed by the forms.
    const textFields = event.currentTarget.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>(
      "input[required]:not([type]), input[type=text][required], textarea[required]",
    );
    for (const field of textFields) {
      if (field.willValidate && !field.value.trim()) {
        field.setCustomValidity("Renseignez ce champ.");
        field.reportValidity();
        return;
      }
    }
    if (step.validate && !step.validate()) return;
    if (last) onSave();
    else goToStep(index + 1);
  }

  return (
    <form
      className="cc-card cc-wizard"
      aria-labelledby={`${id}-title`}
      aria-busy={saving}
      autoComplete="off"
      data-testid={testId}
      onSubmit={submitStep}
      onInput={({ target }) => {
        if (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement) {
          if (target.validity.customError) target.setCustomValidity("");
        }
      }}
    >
      <header className="cc-wizard-header">
        <h2 id={`${id}-title`}>{title}</h2>
        <p id={`${id}-progress`}>Étape {index + 1} sur {steps.length}</p>
      </header>
      <div className="cc-wizard-layout">
        <nav className="cc-wizard-sidebar" aria-label="Navigation de l’assistant">
          <ol className="cc-wizard-steps" role="list" aria-label="Étapes de configuration">
            {steps.map(({ label }, stepIndex) => {
              const completed = stepIndex < index;
              const stepLabel = (
                <>
                  <span className="cc-wizard-step-number" aria-hidden="true">
                    {completed ? <Check size={13} /> : stepIndex + 1}
                  </span>
                  {label}
                </>
              );
              return (
                <li key={label} aria-current={stepIndex === index ? "step" : undefined}>
                  {completed ? (
                    <button type="button" onClick={() => goToStep(stepIndex)} disabled={saving}>
                      {stepLabel}
                    </button>
                  ) : (
                    <span>{stepLabel}</span>
                  )}
                </li>
              );
            })}
          </ol>
          <div className="cc-wizard-guide">
            <p className="cc-wizard-guide-title">À cette étape</p>
            <p id={`${id}-help`}>{step.help}</p>
          </div>
        </nav>
        <div className="cc-wizard-body">
          <h3
            id={`${id}-step`}
            tabIndex={-1}
            data-admin-modal-initial-focus
            ref={headingRef}
            aria-describedby={`${id}-progress ${id}-help`}
          >
            {step.heading}
          </h3>
          <fieldset
            className="cc-wizard-fields"
            key={index}
            aria-labelledby={`${id}-step`}
            disabled={saving}
          >
            {step.fields}
          </fieldset>
        </div>
      </div>
      {feedback && (
        <p
          className="cc-wizard-feedback"
          role={feedback.kind === "err" ? "alert" : "status"}
          data-testid={feedback.testId}
        >
          {feedback.text}
        </p>
      )}
      <footer className="cc-wizard-actions">
        {onCancel && (
          <button type="button" className="cc-btn" onClick={onCancel} disabled={saving}>
            Annuler
          </button>
        )}
        {index > 0 && (
          <button
            type="button"
            className="cc-btn"
            onClick={() => goToStep(index - 1)}
            disabled={saving}
          >
            Retour
          </button>
        )}
        <button
          type="submit"
          className="cc-btn cc-btn-primary"
          disabled={saving}
          data-testid={last ? submitTestId : undefined}
        >
          {saving ? savingLabel : last ? saveLabel : "Continuer"}
        </button>
      </footer>
    </form>
  );
}
