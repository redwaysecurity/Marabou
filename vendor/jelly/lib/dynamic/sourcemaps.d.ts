/*! DO NOT INSTRUMENT */
import { CodeSnippetLocation, SourceObject } from "../typings/jalangi";
import { SourceMap } from "node:module";
export declare function mapToOriginalLocation(sourceMap: SourceMap, memoryLocation: CodeSnippetLocation): CodeSnippetLocation;
export declare function decodeAndSetSourceMap(sourceCode: string, filename: string): boolean;
export declare function getSourceObject(compiledSourceObject: SourceObject): SourceObject;
export declare function extractCodeSnippet(code: string, loc: CodeSnippetLocation): string;
