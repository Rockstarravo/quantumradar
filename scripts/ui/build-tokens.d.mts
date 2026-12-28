// Types for the console's token tests.
export interface Token {
  $value: string | number;
  $extensions?: Record<string, string>;
  $deprecated?: string;
}
export type Theme = "light" | "dark";
export function flatten(node: object): Map<string, Token>;
export function resolve(tokens: Map<string, Token>, path: string, theme: Theme): string | number;
export function cssName(path: string): string;
export function buildCSS(source: object): string;
export function buildGalleryCSS(source: object): string;
