export function scrollModalToTop(target: HTMLElement | null): void {
  requestAnimationFrame(() => {
    target?.closest('.modal-backdrop')?.scrollTo({ top: 0, behavior: 'smooth' });
  });
}
