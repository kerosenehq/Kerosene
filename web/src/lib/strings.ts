// Every user-visible string, in one place so another language can be added
// as a second table.

export const t = {
  appName: 'Kerosene',
  homeAria: 'Kerosene home',
  unlockTitle: 'Unlock your drive',
  unlockTagline: 'Your files and photos, encrypted end to end.',
  unlockHint: 'Your files are decrypted in this browser, never on the server.',
  unlockStatusDeriving: 'Deriving your key. This takes a moment on purpose.',
  unlockStatusChecking: 'Checking the vault against the last state this browser saw.',
  unlockStatusDone: 'Unlocked.',
  password: 'Vault password',
  recoveryPhrase: 'Recovery phrase',
  recoveryPhraseHint: 'Enter your 24-word recovery phrase separated by spaces. It works even without a hardware security key.',
  recoveryPlaceholder: '24-word recovery phrase',
  useVaultPassword: 'Use vault password',
  wrongRecoveryPhrase: 'That recovery phrase does not open this vault.',
  versionLine: (v: string) => `Version ${v}. Release signature verified by the Kerosene extension.`,
  serverVersion: 'Server',
  webAppVersion: 'Web app',
  unsignedBuild: 'unsigned build',
  unlock: 'Unlock',
  unlocking: 'Unlocking…',
  wrongPassword: 'Wrong password.',
  tooManyAttempts: (s: number) => `Too many attempts. Try again in ${s} s.`,
  unlockFailed: 'Could not open the vault.',
  tampered: 'The server sent data that failed a check, so the keys were dropped. Your files were not shown or changed. This can mean the server was modified or rolled back.',
  untrustedCertificate:
    "This browser does not trust this server's certificate yet, and Kerosene's service worker only runs on a trusted connection. Import the server's certificate authority (/ca.crt) as a trusted authority in this browser, after checking its fingerprint against `kerosene tls show` on the server, then reload. On a phone, use Add a device on a computer that already works.",
  noServiceWorker: 'This browser blocks the service worker Kerosene needs to show files. Private windows in some browsers do this.',
  newButton: 'Add',
  add: 'Add',
  newFolder: 'New folder',
  uploadFiles: 'Upload files',
  uploadFolder: 'Upload a folder',
  myFiles: 'Files',
  photos: 'Photos',
  trash: 'Trash',
  comingSoon: 'Coming soon',
  lock: 'Lock',
  lockNow: 'Lock now',
  switchToDark: 'Switch to dark theme',
  switchToLight: 'Switch to light theme',
  stateOn: 'On',
  stateOff: 'Off',
  today: 'Today',
  yesterday: 'Yesterday',
  sortNewest: 'Newest first',
  sortOldest: 'Oldest first',
  sortNameAsc: 'Name A–Z',
  sortNameDesc: 'Name Z–A',
  sortSizeDesc: 'Largest first',
  folderMeta: (folders: number, files: number) => {
    const f = folders ? `${folders} ${folders === 1 ? 'folder' : 'folders'}` : '';
    const n = files ? `${files} ${files === 1 ? 'file' : 'files'}` : '';
    if (f && n) return `${f} and ${n}`;
    return f || n || '0 files';
  },
  searchMeta: (n: number) => `${n} ${n === 1 ? 'match' : 'matches'}`,
  itemCount: (n: number) => `${n} ${n === 1 ? 'item' : 'items'}`,
  ofTotal: (total: string) => `of ${total}`,
  storageLabel: 'Storage used',
  sectionsLabel: 'Sections',
  viewLabel: 'View',
  more: 'More',
  kind: 'Kind',
  contents: 'Contents',
  dimensions: 'Dimensions',
  encryptedTitle: 'Encrypted on your devices',
  encryptedBody: (isFolder: boolean) =>
    `The server stores this ${isFolder ? 'folder' : 'file'} and its name as ciphertext it cannot read.`,
  cantPreview: "Kerosene can't preview this kind of file.",
  downloadToOpen: 'Download to open',
  encryptingInBrowser: 'Encrypting in this browser',
  sealedAndStored: (where: string) => `Sealed and stored in ${where}`,
  uploadingOf: (left: number, total: number) => `Uploading ${left} of ${total} ${total === 1 ? 'file' : 'files'}`,
  uploadedCount: (n: number) => `${n} ${n === 1 ? 'file' : 'files'} uploaded`,
  photosAndVideos: (photos: number, videos: number) => {
    const p = `${photos.toLocaleString()} ${photos === 1 ? 'photo' : 'photos'}`;
    if (!videos) return p;
    return `${p} and ${videos.toLocaleString()} ${videos === 1 ? 'video' : 'videos'}`;
  },
  albumCount: (n: number) => `${n} ${n === 1 ? 'album' : 'albums'}`,
  kindPdf: 'PDF document',
  kindPng: 'PNG image',
  kindJpeg: 'JPEG image',
  kindHeic: 'HEIC photo',
  kindWebp: 'WebP image',
  kindGif: 'GIF image',
  kindMp4: 'MP4 video',
  kindMov: 'QuickTime video',
  kindMarkdown: 'Markdown text',
  kindPlainText: 'Plain text',
  kindSpreadsheet: 'Spreadsheet',
  kindWordDoc: 'Word document',
  kindZip: 'ZIP archive',
  kindPublicKey: 'Public key',
  kindImage: 'Image',
  kindVideo: 'Video',
  kindAudio: 'Audio',
  kindArchive: 'Archive',
  kindCode: 'Source code',
  kindDoc: 'Document',
  kindFile: 'File',
  selectItem: (name: string) => `Select ${name}`,
  andMore: ', and more',
  upload: 'Upload',
  addDevice: 'Add a device',
  changePassword: 'Change password',
  currentPassword: 'Current password',
  newPassword: 'New password',
  repeatPassword: 'Repeat the new password',
  generatePassphrase: 'Generate a passphrase',
  passphraseHint: 'Seven random words: far harder to guess than anything a person makes up. Write them down or keep them in a password manager; Kerosene cannot show them again.',
  weakPassword: (bits: number, aim: number) => `This password looks weak (about ${bits} bits by a cautious estimate; ${aim} or more is the aim). Anyone who copies the vault can guess offline for as long as they like.`,
  keepWeak: 'Keep this weak password anyway',
  passwordsDiffer: 'The new passwords do not match.',
  passwordChanged: 'Password changed. Other devices keep working; use the new password next time you unlock.',
  changingPassword: 'Changing… (this takes a few seconds)',
  hardware2fa: 'Hardware 2FA',
  hw2faStatusOn: 'Hardware security key required on unlock',
  hw2faStatusOff: 'Hardware 2FA is off',
  hw2faIntro:
    'Mixes a 32-byte WebAuthn PRF (FIDO2 hmac-secret) output from your security key with your password before deriving the vault slot key.',
  hw2faRecoveryNote:
    'Your 24-word recovery phrase and paired mobile devices stay independent, so losing the key never locks you out.',
  hw2faEnable: 'Enable hardware 2FA',
  hw2faDisable: 'Disable hardware 2FA',
  hw2faWorking: 'Touch your security key…',
  hw2faEnabledToast: 'Hardware 2FA enabled. Your security key will be requested on the next unlock.',
  hw2faDisabledToast: 'Hardware 2FA disabled. Password-only unlock is restored.',
  hw2faUnsupported: 'This browser does not support WebAuthn security keys.',
  hw2faIpWarning: (host: string) =>
    `WebAuthn requires a hostname (such as https://localhost or https://<name>.local), not an IP address (${host}).`,
  hw2faRequiredBadge: 'Hardware security key required',
  hw2faWaitingKey: 'Touch security key…',
  hw2faChangePasswordHint: 'Hardware 2FA is active: you will be asked to touch your security key so 2FA stays enabled.',
  newRecoveryPhrase: 'New recovery phrase',
  rotateRecoveryIntro:
    'Generate a brand-new 24-word recovery phrase. The old recovery phrase stops working immediately once the new one is saved.',
  hw2faRotateRecoveryHint: 'Hardware 2FA is active: you will be asked to touch your security key to confirm.',
  generateNewRecovery: 'Generate new recovery phrase',
  rotatingRecovery: 'Generating…',
  recoveryActiveWarning:
    'This new recovery phrase is now active and the old phrase no longer works. Write all 24 words down in order and keep them offline.',
  recoveryWrittenDown: 'I wrote them down',
  recoveryCheckIntro: 'Enter the three words below to confirm your written copy is right.',
  recoveryCheckWord: (n: number) => `Word #${n}`,
  recoveryShowAgain: 'Show phrase again',
  recoveryConfirm: 'Confirm',
  recoveryCheckMismatch: 'One or more words did not match. Check the phrase below and try again.',
  recoveryRotatedToast: 'Recovery phrase rotated. The old phrase no longer works.',
  activity: 'Activity',
  activityIntro: 'Sealed activity log for this vault, newest first. Stored encrypted in the vault index.',
  activityEmpty: 'No activity recorded yet.',
  activityRefresh: 'Refresh',
  activityBanner: (n: number) =>
    `${n} failed unlock ${n === 1 ? 'attempt' : 'attempts'} since your last unlock`,
  activityView: 'View activity',
  backups: 'Backups',
  backupsIntro: 'Signed encrypted snapshots of this vault. The server copies ciphertext on a schedule; your browser signs each snapshot on unlock.',
  backupsNotConfigured: 'Online backups are not configured on this server. Start kerosene serve with --backup-dir DIR to enable scheduled and one-click backups.',
  backupNow: 'Back up now',
  backingUp: 'Backing up…',
  backupLast: 'Last signed backup',
  backupNever: 'Never',
  backupSchedule: 'Schedule',
  backupManualOnly: 'Manual only',
  backupEveryHours: (h: number) => (h === 1 ? 'Every hour' : `Every ${h} hours`),
  backupEveryMinutes: (m: number) => (m === 1 ? 'Every minute' : `Every ${m} minutes`),
  backupEverySeconds: (s: number) => `Every ${s} s`,
  backupKeeping: (n: number) => `keeping ${n}`,
  backupGenerations: 'Generations',
  backupEmpty: 'No backup generations yet. Use Back up now to take the first snapshot.',
  backupSigned: 'Signed',
  backupPending: 'Pending signature',
  backupBlobs: (n: number) => `${n} ${n === 1 ? 'blob' : 'blobs'}`,
  backupDoneToast: (counter: number) => `Backup #${counter} saved and signed.`,
  backupStaleBanner: 'No signed backup in the last 7 days.',
  backupView: 'Backups',
  backupLastError: (msg: string) => `Last scheduled backup failed: ${msg}`,
  versions: 'Versions',
  noVersions: 'No earlier versions. Replacing the file keeps the old one here.',
  restoreVersion: 'Restore this version',
  deleteVersion: 'Delete this version',
  deleteVersionConfirm: 'Delete for good',
  versionRestored: (when: string) => `Restored the version from ${when}. The content it replaced is now a version.`,
  versionSettings: 'Versions',
  versionSettingsIntro: 'When a file is replaced, its old content is kept as a version. A version stays while it is among the newest kept per file, or younger than the days below.',
  keepVersions: 'Keep at least this many per file',
  keepDays: 'Keep every version for this many days',
  versionSpace: (n: number, size: string) => `${n} ${n === 1 ? 'version' : 'versions'} use ${size}.`,
  versionSettingsSaved: (pruned: number) => (pruned ? `Saved. ${pruned} older ${pruned === 1 ? 'version was' : 'versions were'} deleted.` : 'Saved.'),
  conflictTitle: 'This name is taken',
  conflictBody: (name: string) => `A file named ${name} is already here.`,
  conflictReplace: 'Replace',
  conflictReplaceHint: 'The current file is kept as a version.',
  conflictKeepBoth: 'Keep both',
  conflictSkip: 'Skip',
  conflictApplyAll: (n: number) => `Do this for the next ${n} ${n === 1 ? 'conflict' : 'conflicts'} too`,
  lockEverything: 'Lock everything now',
  lockEverythingHint: 'Locks the vault on every device at once and logs it as a panic.',
  lockEverythingConfirm: 'Lock the vault everywhere now? Every open tab and device will need to unlock again.',
  blockedBanner: (name: string) => `A panic blocked ${name}. It cannot unlock until you revoke or keep it.`,
  blockedUnknown: 'an unknown device',
  blockedRevoke: 'Revoke',
  blockedKeep: 'Keep',
  blockedKeptToast: (name: string) => `${name} can unlock again.`,
  blockedRevokedToast: (name: string) => `${name} was revoked.`,
  revokeDeviceTitle: 'Revoke device',
  revokeDeviceIntro: (name: string) => `${name} loses its unlock key for good. Enter your password to confirm.`,
  revokingDevice: 'Revoking…',
  dismiss: 'Dismiss',
  activityEvent: (event: number, detail: number, device: string | null) => {
    const dev = device ? ` (${device})` : '';
    switch (event) {
      case 1:
        return 'Unlocked with password';
      case 2:
        return 'Unlocked with recovery phrase';
      case 3:
        return `Unlocked with device${dev}`;
      case 4:
        return 'Unlocked with password + hardware 2FA';
      case 5:
        return `${detail} failed unlock ${detail === 1 ? 'attempt' : 'attempts'}`;
      case 6: {
        const why =
          detail === 1 ? 'manual' : detail === 2 ? 'idle timeout' : detail === 3 ? 'system sleep' : detail === 4 ? 'panic' : `code ${detail}`;
        return `Vault locked (${why})`;
      }
      case 7:
        return 'Password changed';
      case 8:
        return 'Recovery phrase rotated';
      case 9:
        return `Device enrolled${dev}`;
      case 10:
        return `Device revoked${dev}`;
      case 11:
        return 'Hardware 2FA enabled';
      case 12:
        return 'Hardware 2FA disabled';
      case 13:
        return 'Server started';
      case 14:
        return `Drop box full (${detail} ${detail === 1 ? 'item' : 'items'} dropped)`;
      case 15:
        return device ? `Panic lock from device${dev}` : 'Panic lock (Lock everything now)';
      case 16:
        return `Device blocked by panic${dev}`;
      case 17:
        return `Blocked device kept${dev}`;
      case 18:
        return `Backup snapshot #${detail} taken`;
      case 19:
        return `Backup snapshot #${detail} signed`;
      case 20:
        return 'Scheduled backup failed';
      case 21: {
        const why =
          detail === 1
            ? 'malformed item'
            : detail === 2
              ? 'unknown or revoked uploader'
              : detail === 3
                ? 'invalid signature'
                : detail === 4
                  ? 'missing or invalid blob'
                  : 'rejected';
        return `Locked upload rejected (${why})${dev}`;
      }
      case 22:
        return `Added ${detail} ${detail === 1 ? 'photo' : 'photos'} from background backup${dev}`;
      default:
        return `Event ${event}`;
    }
  },
  addDeviceHint: 'Scan the code with the phone or computer you want to add. It opens a page that installs and checks this server’s certificate.',
  addDeviceLocalOnly: 'Kerosene only listens on this computer, so other devices cannot reach it. Restart it with your network address, for example kerosene serve --listen 192.168.1.20:8443.',
  copyLink: 'Copy link',
  copied: 'Copied',
  fingerprint: 'Certificate fingerprint',
  setupTitle: 'Add this device',
  setupIntro: 'Kerosene uses its own certificate. Install it once on this device, and the browser will trust this server, and only this server.',
  setupStep1: 'Download the certificate',
  setupStep2: 'Install it',
  setupStep3: 'Open Kerosene',
  setupChecking: 'Checking the certificate…',
  setupMatch: 'The certificate matches the code you scanned.',
  setupAnchorPinned: 'Vault state pinned for first unlock (rollback and downgrade protection active).',
  setupMismatch: 'The certificate does NOT match the code you scanned. Do not install it: something between this device and the server may be intercepting the connection.',
  setupNoCode: 'Open this page by scanning the code under Settings → Add a device, so the certificate can be checked.',
  setupFailed: 'Could not download the certificate.',
  setupOpen: 'Open Kerosene',
  setupOther: 'Using another device?',
  setupOtherHide: 'Hide other devices',
  setupDownloadProfile: 'Download Apple profile (.mobileconfig)',
  setupDownloadCert: 'Download certificate (kerosene-ca.crt)',
  setupDownloadRawCert: 'Or download raw certificate (kerosene-ca.crt)',
  setupCopyCmd: 'Copy command',
  setupCopied: 'Copied',
  storageUsed: (used: string, free: string) => `${used} used · ${free} free`,
  searchPlaceholder: 'Search files and photos',
  listView: 'List view',
  gridView: 'Grid view',
  settings: 'Settings',
  menu: 'Menu',
  colName: 'Name',
  colModified: 'Modified',
  colSize: 'Size',
  emptyFolder: 'This folder is empty',
  emptyHint: 'Drop files here, or use Add to upload.',
  noMatches: 'Nothing in this folder matches.',
  dropHere: 'Drop to upload to',
  folderName: 'Folder name',
  create: 'Create',
  cancel: 'Cancel',
  download: 'Download',
  open: 'Open',
  selectAll: 'Select all',
  selected: (n: number) => `${n} selected`,
  transfers: 'Transfers',
  uploading: (n: number) => `Uploading ${n} ${n === 1 ? 'item' : 'items'}`,
  uploadsDone: 'Uploads complete',
  pause: 'Pause',
  resume: 'Resume',
  retry: 'Retry',
  remove: 'Remove',
  close: 'Close',
  statusQueued: 'Queued',
  statusPaused: 'Paused',
  statusDone: 'Done',
  statusFailed: 'Failed',
  statusWaiting: 'Connection lost, retrying…',
  statusLocked: 'Waiting for unlock',
  renamedTo: (name: string) => `Saved as ${name}`,
  lockedOut: 'The drive was locked.',
  aboutLine: (v: string) => `Kerosene ${v} · self-hosted, end-to-end encrypted`,
  back: 'Back',
  rename: 'Rename',
  move: 'Move',
  moveTo: 'Move to…',
  moveHere: 'Move here',
  moveTitle: (n: number) => `Move ${n} ${n === 1 ? 'item' : 'items'}`,
  moved: (n: number, where: string) => `Moved ${n} ${n === 1 ? 'item' : 'items'} to ${where}`,
  toTrash: 'Move to trash',
  trashed: (n: number) => `Moved ${n} ${n === 1 ? 'item' : 'items'} to trash`,
  undo: 'Undo',
  restore: 'Restore',
  restored: (n: number) => `Restored ${n} ${n === 1 ? 'item' : 'items'}`,
  deleteForever: 'Delete permanently',
  deleteTitle: (n: number) => `Delete ${n} ${n === 1 ? 'item' : 'items'} permanently?`,
  deleteBody: 'They cannot be recovered. Their encryption keys are destroyed.',
  emptyTrash: 'Empty trash',
  emptyTrashTitle: 'Empty the trash?',
  emptyTrashBody: 'Everything in the trash is deleted permanently. This cannot be undone.',
  trashEmpty: 'The trash is empty',
  trashHint: 'Items you delete stay here until you empty the trash.',
  deletedFreed: (size: string) => `Deleted permanently, ${size} freed`,
  colLocation: 'Location',
  colTrashed: 'Deleted',
  details: 'Details',
  preview: 'Preview',
  downloadZip: 'Download as ZIP',
  preparingZip: 'Preparing ZIP…',
  searchResults: (q: string) => `Results for “${q}”`,
  noResults: 'No files or folders match.',
  searching: 'Searching…',
  newName: 'New name',
  save: 'Save',
  type: 'Type',
  size: 'Size',
  modifiedLabel: 'Modified',
  location: 'Location',
  contains: (files: number, folders: number) => `${files} ${files === 1 ? 'file' : 'files'}, ${folders} ${folders === 1 ? 'folder' : 'folders'}`,
  folderKind: 'Folder',
  noPreview: 'No preview for this file type',
  previewFailed: 'Could not load a preview for this file',
  videoUnsupported: 'This browser cannot play this video codec. Download the file to play it.',
  previewTruncated: (size: string) => `Showing the first ${size}. Download the file to see all of it.`,
  zoomIn: 'Zoom in',
  zoomOut: 'Zoom out',
  fitScreen: 'Fit to screen',
  previous: 'Previous',
  next: 'Next',
  page: (n: number, total: number) => `Page ${n} of ${total}`,
  loading: 'Loading…',
  liveUpdates: 'Changes from other devices appear automatically',
  photosEmpty: 'No photos yet',
  photosHint: 'Drop photos and videos here, or use Upload. They appear by the date they were taken.',
  processing: (n: number) => `Preparing ${n} ${n === 1 ? 'photo' : 'photos'}…`,
  photoCount: (n: number) => `${n.toLocaleString()} ${n === 1 ? 'item' : 'items'}`,
  moveToPhotos: 'Move to Photos',
  moveToFiles: 'Move to Files',
  select: 'Select',
  clearSelection: 'Clear selection',
  // Albums and quick filters.
  albums: 'Albums',
  newAlbum: 'New album',
  albumName: 'Album name',
  filterAll: 'All',
  favorites: 'Favorites',
  videos: 'Videos',
  raw: 'RAW',
  screenshots: 'Screenshots',
  panoramas: 'Panoramas',
  favorite: 'Favorite',
  addFavorite: 'Add to favorites',
  removeFavorite: 'Remove from favorites',
  favorited: (n: number) => `Added ${n} ${n === 1 ? 'item' : 'items'} to favorites`,
  unfavorited: (n: number) => `Removed ${n} ${n === 1 ? 'item' : 'items'} from favorites`,
  addToAlbum: 'Add to album',
  addToAlbumTitle: (n: number) => `Add ${n} ${n === 1 ? 'item' : 'items'} to an album`,
  newAlbumWith: 'New album',
  removeFromAlbum: 'Remove from album',
  setCover: 'Use as album cover',
  autoCover: 'Use the newest photo as cover',
  coverSet: 'Album cover changed',
  addedToAlbum: (n: number, name: string) => (n === 0 ? `Already in ${name}` : `Added ${n} ${n === 1 ? 'item' : 'items'} to ${name}`),
  removedFromAlbum: (n: number, name: string) => `Removed ${n} ${n === 1 ? 'item' : 'items'} from ${name}`,
  albumCreated: (name: string) => `Created ${name}`,
  renameAlbum: 'Rename album',
  deleteAlbum: 'Delete album',
  deleteAlbumTitle: (name: string) => `Delete “${name}”?`,
  deleteAlbumBody: 'The album goes away. Its photos and videos stay in Photos.',
  albumDeleted: (name: string) => `Deleted ${name}`,
  albumNameTaken: 'An album with this name already exists.',
  albumMenu: 'Album options',
  albumsEmpty: 'No albums yet',
  albumsHint: 'Create one here, or select photos in the timeline and choose Add to album.',
  albumEmpty: 'This album is empty',
  albumEmptyHint: 'Select photos in the Photos timeline and choose Add to album.',
  filterEmpty: 'Nothing here',
  favoritesHint: 'Select photos and press the heart to keep them here.',
  selectAllIn: (label: string) => `Select all of ${label}`,
  albumSpan: (from: string, to: string) => (from === to ? from : `${from} – ${to}`),
  photosSkipped: (names: string[]) =>
    `Photos takes only photos and videos. Skipped ${names.length === 1 ? names[0] : names.length <= 3 ? names.join(', ') : `${names.slice(0, 3).join(', ')} and ${names.length - 3} more`}.`,
  albumUploadAddFailed: 'Uploaded to Photos, but could not be added to the album.',
};
