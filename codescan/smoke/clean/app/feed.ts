import { interval } from "rxjs";

export const ticks = interval(1000).subscribe({
  next: (n) => console.log(n),
  error: (err) => console.error(err),
});
