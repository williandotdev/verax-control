import { cva } from 'class-variance-authority';

export const buttonVariants = cva(
  'inline-flex items-center justify-center gap-2 rounded-full text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        primary: 'bg-primary text-primary-foreground hover:bg-primary-hover',
        secondary:
          'border border-border bg-surface-raised text-foreground shadow-xs hover:border-border-strong hover:bg-foreground/5',
        ghost: 'text-foreground hover:bg-foreground/[0.06]',
        danger: 'bg-critical text-white hover:bg-critical/90',
      },
      size: {
        sm: 'h-8 px-3.5',
        md: 'h-9 px-4.5',
        icon: 'size-9',
      },
    },
    defaultVariants: { variant: 'primary', size: 'md' },
  },
);
