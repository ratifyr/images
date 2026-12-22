import { interval } from "rxjs";

// unhandled-subscribe: no error callback, so a failure is silent
export const ticks = interval(1000).subscribe((n) => console.log(n));
