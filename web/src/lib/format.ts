// Sizes in decimal units (like the storage meter in the reference UI) and
// dates in the browser's locale.

import type { Place } from './api';
import { t } from './strings';

const units = ['B', 'KB', 'MB', 'GB', 'TB'];

/** A location's name; the two roots have none of their own. */
export function placeName(p: Place): string {
  if (p.root === 'photos') return t.photos;
  if (p.root === 'files') return t.myFiles;
  return p.name;
}

export function formatSize(bytes: number): string {
  if (bytes < 1000) return `${bytes} B`;
  let v = bytes;
  let i = 0;
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000;
    i++;
  }
  return `${v.toFixed(v < 10 ? 2 : v < 100 ? 1 : 0)} ${units[i]}`;
}

export function formatSpeed(bytesPerSecond: number): string {
  return `${formatSize(Math.round(bytesPerSecond))}/s`;
}

const dateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const shortFmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'short' });
const timeFmt = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });
const dayMonthFmt = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short' });
const dayMonthYearFmt = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short', year: 'numeric' });

export function formatDate(ms: number): string {
  return ms > 0 ? dateFmt.format(new Date(ms)) : '—';
}

export function formatShortDate(ms: number): string {
  return ms > 0 ? shortFmt.format(new Date(ms)) : '';
}

/** Concise row date: "Today, 09:14", "Yesterday", "24 Nov", or "24 Nov 2025". */
export function formatRowDate(ms: number): string {
  if (ms <= 0) return '—';
  const d = new Date(ms);
  const now = new Date();
  const startToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const startYesterday = startToday - 86_400_000;
  if (ms >= startToday && ms < startToday + 86_400_000) {
    return `${t.today}, ${timeFmt.format(d)}`;
  }
  if (ms >= startYesterday && ms < startToday) {
    return t.yesterday;
  }
  return d.getFullYear() === now.getFullYear() ? dayMonthFmt.format(d) : dayMonthYearFmt.format(d);
}

export function formatEta(seconds: number): string {
  if (!isFinite(seconds) || seconds <= 0) return '';
  if (seconds < 60) return `${Math.ceil(seconds)} s`;
  if (seconds < 3600) return `${Math.ceil(seconds / 60)} min`;
  return `${(seconds / 3600).toFixed(1)} h`;
}

/** A coarse type from the name, for icons and grouping. */
export type FileType = 'folder' | 'image' | 'video' | 'audio' | 'pdf' | 'sheet' | 'text' | 'archive' | 'code' | 'doc' | 'file';

/** Camera RAW extensions (the server decodes them with LibRaw). */
const RAW = [
  'dng', 'cr2', 'cr3', 'crw', 'nef', 'nrw', 'arw', 'srf', 'sr2', 'raf', 'orf', 'rw2', 'rwl',
  'pef', 'srw', 'x3f', '3fr', 'fff', 'iiq', 'erf', 'mef', 'mos', 'mrw', 'kdc', 'dcr', 'raw',
];

/** False for images browsers cannot draw (HEIC outside Safari, TIFF, RAW): show the stored preview instead. */
export function browserDraws(name: string): boolean {
  const ext = name.includes('.') ? name.split('.').pop()!.toLowerCase() : '';
  return !['heic', 'heif', 'hif', 'tif', 'tiff', ...RAW].includes(ext);
}

export function fileType(name: string, kind: 'folder' | 'file'): FileType {
  if (kind === 'folder') return 'folder';
  const ext = name.includes('.') ? name.split('.').pop()!.toLowerCase() : '';
  if (['jpg', 'jpeg', 'jfif', 'png', 'gif', 'webp', 'avif', 'heic', 'heif', 'hif', 'bmp', 'tif', 'tiff', 'svg', ...RAW].includes(ext)) return 'image';
  if (['mp4', 'm4v', 'mov', 'webm', 'mkv', '3gp', 'avi'].includes(ext)) return 'video';
  if (['mp3', 'm4a', 'ogg', 'oga', 'opus', 'flac', 'wav', 'aac'].includes(ext)) return 'audio';
  if (ext === 'pdf') return 'pdf';
  if (['xls', 'xlsx', 'ods', 'csv'].includes(ext)) return 'sheet';
  if (['zip', 'rar', '7z', 'tar', 'gz', 'xz', 'zst', 'bz2'].includes(ext)) return 'archive';
  if (['rs', 'ts', 'js', 'mjs', 'cjs', 'py', 'go', 'c', 'h', 'cpp', 'java', 'sh', 'json', 'toml', 'yaml', 'yml', 'html', 'css', 'svelte', 'key', 'pub'].includes(ext))
    return 'code';
  if (['doc', 'docx', 'odt', 'ppt', 'pptx', 'odp', 'rtf'].includes(ext)) return 'doc';
  if (['txt', 'md', 'log'].includes(ext)) return 'text';
  return 'file';
}

/** Human-friendly kind description for Details and Viewer fallback. */
export function fileKindLabel(name: string, kind: 'folder' | 'file', mime?: string): string {
  if (kind === 'folder') return t.folderKind;
  const ext = name.includes('.') ? name.split('.').pop()!.toLowerCase() : '';
  switch (ext) {
    case 'pdf': return t.kindPdf;
    case 'png': return t.kindPng;
    case 'jpg':
    case 'jpeg':
    case 'jfif': return t.kindJpeg;
    case 'heic':
    case 'heif':
    case 'hif': return t.kindHeic;
    case 'webp': return t.kindWebp;
    case 'gif': return t.kindGif;
    case 'mp4':
    case 'm4v': return t.kindMp4;
    case 'mov': return t.kindMov;
    case 'md': return t.kindMarkdown;
    case 'txt': return t.kindPlainText;
    case 'xls':
    case 'xlsx':
    case 'ods':
    case 'csv': return t.kindSpreadsheet;
    case 'doc':
    case 'docx':
    case 'odt': return t.kindWordDoc;
    case 'zip': return t.kindZip;
    case 'pub': return t.kindPublicKey;
    default: {
      const ft = fileType(name, kind);
      if (ft === 'image') return t.kindImage;
      if (ft === 'video') return t.kindVideo;
      if (ft === 'audio') return t.kindAudio;
      if (ft === 'archive') return t.kindArchive;
      if (ft === 'code') return t.kindCode;
      if (ft === 'doc') return t.kindDoc;
      if (ft === 'text') return t.kindPlainText;
      return mime || t.kindFile;
    }
  }
}
