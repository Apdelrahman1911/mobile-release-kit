import { forwardRef, useId, useState } from 'react';
import type {
  ButtonHTMLAttributes,
  HTMLAttributes,
  InputHTMLAttributes,
  LabelHTMLAttributes,
  ReactNode,
  SelectHTMLAttributes,
  TextareaHTMLAttributes,
} from 'react';
import { cn } from './utils.ts';

export interface LabelProps extends LabelHTMLAttributes<HTMLLabelElement> {
  required?: boolean;
  optional?: boolean;
}

export const Label = forwardRef<HTMLLabelElement, LabelProps>(function Label(
  { className, required = false, optional = false, children, ...props },
  ref,
) {
  return (
    <label ref={ref} className={cn('ui-label', className)} {...props}>
      {children}
      {required && (
        <>
          <span className="ui-label__required" aria-hidden="true">
            *
          </span>
          <span className="ui-sr-only"> (required)</span>
        </>
      )}
      {optional && <span className="ui-label__optional">Optional</span>}
    </label>
  );
});

Label.displayName = 'Label';

export interface InputProps extends InputHTMLAttributes<HTMLInputElement> {}

export const Input = forwardRef<HTMLInputElement, InputProps>(function Input(
  { className, type = 'text', ...props },
  ref,
) {
  return <input ref={ref} type={type} className={cn('ui-input', className)} {...props} />;
});

Input.displayName = 'Input';

export interface TextareaProps extends TextareaHTMLAttributes<HTMLTextAreaElement> {}

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaProps>(function Textarea(
  { className, ...props },
  ref,
) {
  return <textarea ref={ref} className={cn('ui-textarea', className)} {...props} />;
});

Textarea.displayName = 'Textarea';

export interface SelectOption {
  label: string;
  value: string;
  disabled?: boolean;
}

export interface SelectProps extends SelectHTMLAttributes<HTMLSelectElement> {
  options?: readonly SelectOption[];
}

export const Select = forwardRef<HTMLSelectElement, SelectProps>(function Select(
  { className, options, children, ...props },
  ref,
) {
  return (
    <select ref={ref} className={cn('ui-select', className)} {...props}>
      {options?.map((option) => (
        <option key={option.value} value={option.value} disabled={option.disabled}>
          {option.label}
        </option>
      ))}
      {children}
    </select>
  );
});

Select.displayName = 'Select';

export interface CheckboxProps extends InputHTMLAttributes<HTMLInputElement> {}

export const Checkbox = forwardRef<HTMLInputElement, CheckboxProps>(function Checkbox(
  { className, ...props },
  ref,
) {
  return <input ref={ref} type="checkbox" className={cn('ui-checkbox', className)} {...props} />;
});

Checkbox.displayName = 'Checkbox';

export interface SwitchProps
  extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'onChange' | 'value'> {
  checked?: boolean;
  defaultChecked?: boolean;
  onCheckedChange?: (checked: boolean) => void;
  label?: ReactNode;
  description?: ReactNode;
  size?: 'sm' | 'default';
}

export function Switch({
  checked,
  defaultChecked = false,
  onCheckedChange,
  label,
  description,
  size = 'default',
  className,
  onClick,
  disabled,
  children,
  ...props
}: SwitchProps) {
  const generatedId = useId();
  const [uncontrolled, setUncontrolled] = useState(defaultChecked);
  const actual = checked ?? uncontrolled;
  const labelId = label ? `${generatedId}-label` : undefined;
  const descriptionId = description ? `${generatedId}-description` : undefined;

  const toggle = () => {
    const next = !actual;
    if (checked === undefined) setUncontrolled(next);
    onCheckedChange?.(next);
  };

  return (
    <span className={cn('ui-switch-field', className)} data-size={size}>
      <button
        type="button"
        role="switch"
        aria-checked={actual}
        aria-labelledby={labelId}
        aria-describedby={descriptionId}
        data-state={actual ? 'checked' : 'unchecked'}
        className={cn('ui-switch', `ui-switch--${size}`)}
        disabled={disabled}
        onClick={(event) => {
          onClick?.(event);
          if (!event.defaultPrevented) toggle();
        }}
        {...props}
      >
        <span className="ui-switch__thumb" aria-hidden="true" />
      </button>
      {(label || description) && (
        <span className="ui-switch-field__copy">
          {label && (
            <span id={labelId} className="ui-switch-field__label">
              {label}
            </span>
          )}
          {description && (
            <span id={descriptionId} className="ui-switch-field__description">
              {description}
            </span>
          )}
        </span>
      )}
      {children}
    </span>
  );
}

export interface FormFieldProps extends Omit<HTMLAttributes<HTMLDivElement>, 'children'> {
  label?: ReactNode;
  htmlFor?: string;
  description?: ReactNode;
  error?: ReactNode;
  required?: boolean;
  optional?: boolean;
  children?: ReactNode;
}

export function FormField({
  label,
  htmlFor,
  description,
  error,
  required = false,
  optional = false,
  className,
  children,
  ...props
}: FormFieldProps) {
  const generatedId = useId();
  const descriptionId = `${generatedId}-description`;
  const errorId = `${generatedId}-error`;
  return (
    <div className={cn('ui-field', className)} data-invalid={error ? 'true' : undefined} {...props}>
      {label && (
        <div className="ui-field__label-row">
          <Label htmlFor={htmlFor} required={required} optional={optional}>
            {label}
          </Label>
        </div>
      )}
      {children}
      {error ? (
        <p id={errorId} className="ui-field__error" role="alert">
          {error}
        </p>
      ) : (
        description && (
          <p id={descriptionId} className="ui-field__description">
            {description}
          </p>
        )
      )}
    </div>
  );
}

export const Field = FormField;
export const FieldDescription = ({ className, ...props }: HTMLAttributes<HTMLParagraphElement>) => (
  <p className={cn('ui-field__description', className)} {...props} />
);
export const FieldError = ({ className, ...props }: HTMLAttributes<HTMLParagraphElement>) => (
  <p className={cn('ui-field__error', className)} role="alert" {...props} />
);
