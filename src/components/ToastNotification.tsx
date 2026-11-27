import { AlertTriangle, Clock, X } from 'lucide-react';

export interface ToastMessage {
  id: number;
  variant: 'rate-limit' | 'error';
  title: string;
  description: string;
}

interface ToastNotificationProps {
  toast: ToastMessage | null;
  onDismiss: () => void;
}

export function ToastNotification({ toast, onDismiss }: ToastNotificationProps) {
  return (
    <div
      aria-live="assertive"
      className="pointer-events-none fixed bottom-5 right-5 z-50 flex max-w-sm flex-col gap-2 px-4 sm:px-0"
    >
      {toast && (
        <div
          key={toast.id}
          role="alert"
          className={`animate-fade-up pointer-events-auto flex items-start gap-3 rounded-2xl p-4 shadow-2xl backdrop-blur-xl ring-1 ${
            toast.variant === 'rate-limit'
              ? 'bg-[#171208]/95 text-amber-100 ring-amber-500/40'
              : 'bg-[#1a0b10]/95 text-rose-100 ring-rose-500/40'
          }`}
        >
          {toast.variant === 'rate-limit' ? (
            <Clock className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" aria-hidden="true" />
          ) : (
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" aria-hidden="true" />
          )}

          <div className="min-w-0 flex-1">
            <p className="font-display text-sm font-semibold">{toast.title}</p>
            <p className="mt-0.5 text-xs leading-relaxed opacity-85">
              {toast.description}
            </p>
          </div>

          <button
            type="button"
            onClick={onDismiss}
            aria-label="Dismiss notification"
            className="rounded-lg p-1 opacity-70 transition-opacity hover:opacity-100 focus-visible:outline-2 focus-visible:outline-white cursor-pointer"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
      )}
    </div>
  );
}
