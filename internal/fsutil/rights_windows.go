// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unsafe"
)

var (
	advapi32                 = syscall.NewLazyDLL("advapi32.dll")
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procGetNamedSecurityInfo = advapi32.NewProc("GetNamedSecurityInfoW")
	procSetNamedSecurityInfo = advapi32.NewProc("SetNamedSecurityInfoW")
	procGetAce               = advapi32.NewProc("GetAce")
	procGetDACL              = advapi32.NewProc("GetSecurityDescriptorDacl")
	procDescriptorFromText   = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetVolumePathName    = kernel32.NewProc("GetVolumePathNameW")
	procGetVolumeInformation = kernel32.NewProc("GetVolumeInformationW")
	procGetDriveType         = kernel32.NewProc("GetDriveTypeW")
)

// What an entry of an access list lets an account do with a file or folder.
const (
	readData    = 0x1
	writeData   = 0x2 // in a folder: make files
	appendData  = 0x4 // in a folder: make folders
	deleteChild = 0x40
	deleteIt    = 0x10000
	writeDAC    = 0x40000
	writeOwner  = 0x80000
	genericAll  = 0x10000000
	genericRead = 0x80000000
	genericWr   = 0x40000000

	canRead  = readData | genericRead | genericAll
	canWrite = writeData | appendData | deleteIt | writeDAC | writeOwner | genericWr | genericAll
)

type acl struct {
	revision, _ byte
	size, count uint16
	_           uint16
}

type ace struct {
	kind, flags byte
	_           uint16
	mask        uint32
	sid         syscall.SID // its first bytes
}

const inheritOnly = 0x8

// access is who may do something with a file.
type access struct {
	owner  string // SID
	broad  []string
	named  []string // particular accounts and groups
	remote bool
}

// me is the SID of the account that runs this program.
func me() (string, error) {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String()
}

// trusted are accounts that can get at every file of this PC anyway, and the
// stand-ins for a file's owner.
func trusted(sid, self string) bool {
	switch sid {
	case self, "S-1-5-18", "S-1-5-32-544", "S-1-5-32-551", "S-1-3-0", "S-1-3-4",
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": // TrustedInstaller
		return true
	}
	return hasRID(sid, "500", "512", "518", "519") // administrators of the PC and of its domain
}

// everyone tells the groups that take in accounts nobody chose.
func everyone(sid string) bool {
	return slices.Contains([]string{
		"S-1-1-0", "S-1-2-0", "S-1-2-1", "S-1-5-2", "S-1-5-3", "S-1-5-4", "S-1-5-7", "S-1-5-11", "S-1-5-14", "S-1-5-15",
		"S-1-5-32-545", "S-1-5-32-546", "S-1-5-32-547", "S-1-5-32-555",
	}, sid) || hasRID(sid, "501", "513", "514", "515")
}

func hasRID(sid string, rids ...string) bool {
	return strings.HasPrefix(sid, "S-1-5-21-") && slices.Contains(rids, sid[strings.LastIndexByte(sid, '-')+1:])
}

func utf16(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		p, _ = syscall.UTF16PtrFromString("") // a path with a NUL does not exist
	}
	return p
}

// lookAt reads who else may use path in one of the ways in mask.
func lookAt(path string, mask uint32) (*access, error) {
	self, err := me()
	if err != nil {
		return nil, err
	}
	var owner *syscall.SID
	var list *acl
	var sd syscall.Handle
	const ownerAndList = 0x1 | 0x4
	//nolint:gosec // the calls need the addresses, and fill in the pointers
	if e, _, _ := procGetNamedSecurityInfo.Call(uintptr(unsafe.Pointer(utf16(longPath(path)))), 1, ownerAndList,
		uintptr(unsafe.Pointer(&owner)), 0, uintptr(unsafe.Pointer(&list)), 0, uintptr(unsafe.Pointer(&sd))); e != 0 {
		return nil, &os.PathError{Op: "read the rights of", Path: path, Err: syscall.Errno(e)}
	}
	defer syscall.LocalFree(sd) //nolint:errcheck // nothing to do about it
	a := &access{remote: onServer(path)}
	if owner != nil {
		if a.owner, _ = owner.String(); !trusted(a.owner, self) {
			a.named = append(a.named, a.owner) // can change the rights at any time
		}
	}
	if list == nil {
		a.broad = []string{"S-1-1-0"} // no list at all: everyone may do everything
		return a, nil
	}
	for i := range uintptr(list.count) {
		var e *ace
		//nolint:gosec // as above
		if ok, _, err := procGetAce.Call(uintptr(unsafe.Pointer(list)), i, uintptr(unsafe.Pointer(&e))); ok == 0 {
			return nil, &os.PathError{Op: "read the rights of", Path: path, Err: err}
		}
		// Entries that refuse something are left out: they can only take
		// away from what the others allow.
		if e.kind != 0 && e.kind != 9 || e.flags&inheritOnly != 0 || e.mask&mask == 0 {
			continue
		}
		sid, err := e.sid.String()
		if err != nil {
			return nil, &os.PathError{Op: "read the rights of", Path: path, Err: err}
		}
		switch {
		case trusted(sid, self):
		case everyone(sid):
			a.broad = append(a.broad, sid)
		default:
			a.named = append(a.named, sid)
		}
	}
	return a, nil
}

func accountName(sid string) string {
	s, err := syscall.StringToSid(sid)
	if err != nil {
		return sid
	}
	name, domain, _, err := s.LookupAccount("")
	if err != nil {
		return sid
	}
	if domain != "" && strings.HasPrefix(sid, "S-1-5-21-") { // the others are the same on every PC
		name = domain + `\` + name
	}
	return name
}

func accountNames(sids []string) string {
	var names []string
	for _, s := range sids {
		if n := accountName(s); !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return strings.Join(names, ", ")
}

func volumeOf(path string) *uint16 {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	b := make([]uint16, 32768)
	//nolint:gosec // the call fills b
	if ok, _, _ := procGetVolumePathName.Call(uintptr(unsafe.Pointer(utf16(longPath(path)))), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b))); ok == 0 {
		return utf16(filepath.VolumeName(path) + `\`)
	}
	return &b[0]
}

// onServer reports a path on a network share. The server decides there who
// may do what, and may not know this account under the same SID.
func onServer(path string) bool {
	const remote = 4
	t, _, _ := procGetDriveType.Call(uintptr(unsafe.Pointer(volumeOf(path)))) //nolint:gosec // the call needs the address
	return t == remote
}

// NoRights reports a path on a drive whose file system keeps no rights, such
// as FAT32 and exFAT: there, every account can read and change every file.
func NoRights(path string) bool {
	if onServer(path) {
		return false
	}
	var flags uint32
	const keepsRights = 0x8
	//nolint:gosec // the call fills flags
	ok, _, _ := procGetVolumeInformation.Call(uintptr(unsafe.Pointer(volumeOf(path))), 0, 0, 0, 0, uintptr(unsafe.Pointer(&flags)), 0, 0)
	return ok != 0 && flags&keepsRights == 0
}

// CheckPrivate returns an error if other users can read path, or change it.
// It accepts what cannot be told or changed: a network share, whose server
// decides, a drive without rights, and accounts that were let in by name. Note
// has something to say about those.
func CheckPrivate(path string) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	if NoRights(path) {
		return nil
	}
	a, err := lookAt(path, canRead|canWrite)
	if err != nil || a.remote || len(a.broad) == 0 {
		return nil //nolint:nilerr // reading the file will say what is wrong
	}
	return fmt.Errorf("%s is open to other users of this PC (%s); run: %s", path, accountNames(a.broad), closeCommand(path, a.broad))
}

// closeCommand works in PowerShell and in cmd.exe.
func closeCommand(path string, broad []string) string {
	self, _ := me()
	cmd := `icacls "` + path + `" /inheritance:r /grant:r "` + accountName(self) + `:F"`
	for _, sid := range slices.Compact(slices.Sorted(slices.Values(broad))) {
		cmd += fmt.Sprintf(` /remove:g "*%s"`, sid)
	}
	return cmd
}

// Note says in one sentence who else can read or change a private file that
// CheckPrivate accepts, or nothing.
func Note(path string) string {
	if bad := BadPlace(path); bad != "" {
		return bad
	}
	if a, err := lookAt(path, canRead|canWrite); err == nil && !a.remote && len(a.named) > 0 {
		return path + " can also be read or changed by " + accountNames(a.named)
	}
	return ""
}

// BadPlace says why nothing can keep others from path where it is, or nothing.
func BadPlace(path string) string {
	if NoRights(path) {
		return path + " is on a drive that keeps no file rights (FAT32 or exFAT), so every user of this PC can read and change it; keep it on an NTFS drive"
	}
	if a, err := lookAt(path, canRead|canWrite); err == nil && a.remote && len(a.broad) > 0 {
		return path + " is on a network share, and its rights let others in (" + accountNames(a.broad) + "); keep it on this PC"
	}
	return ""
}

// rightsText is an access list for the current user, the system and the
// administrators, which nothing is inherited into. What everybody may see,
// such as the CA certificate, everybody can read.
func rightsText(folder, public bool) (string, error) {
	self, err := me()
	if err != nil {
		return "", err
	}
	pass := ""
	if folder {
		pass = "OICI" // to what will be in it
	}
	s := "D:P"
	for _, who := range []string{self, "SY", "BA"} {
		s += "(A;" + pass + ";FA;;;" + who + ")"
	}
	if public {
		s += "(A;" + pass + ";FRFX;;;WD)"
	}
	return s, nil
}

func descriptor(folder, public bool) (syscall.Handle, error) {
	text, err := rightsText(folder, public)
	if err != nil {
		return 0, err
	}
	var sd syscall.Handle
	//nolint:gosec // the call needs the addresses
	if ok, _, err := procDescriptorFromText.Call(uintptr(unsafe.Pointer(utf16(text))), 1, uintptr(unsafe.Pointer(&sd)), 0); ok == 0 {
		return 0, fmt.Errorf("making an access list: %w", err)
	}
	return sd, nil
}

func attributes(sd syscall.Handle) *syscall.SecurityAttributes {
	sa := &syscall.SecurityAttributes{SecurityDescriptor: uintptr(sd)}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return sa
}

// MkdirPrivate makes a folder, and those above it that are missing, for the
// current user alone. A folder that is there stays as it is.
func MkdirPrivate(dir string) error {
	st, err := os.Stat(dir)
	if err == nil && st.IsDir() {
		return nil
	}
	if onServer(dir) {
		return os.MkdirAll(dir, 0o700)
	}
	if up := filepath.Dir(dir); up != dir {
		if err := MkdirPrivate(up); err != nil {
			return err
		}
	}
	sd, err := descriptor(true, false)
	if err != nil {
		return err
	}
	defer syscall.LocalFree(sd) //nolint:errcheck // nothing to do about it
	if err := syscall.CreateDirectory(utf16(longPath(dir)), attributes(sd)); err != nil {
		if st, serr := os.Stat(dir); serr == nil && st.IsDir() {
			return nil // another kryptcode was faster
		}
		return &os.PathError{Op: "mkdir", Path: dir, Err: err}
	}
	return nil
}

// createPrivate makes a file that must not exist yet. Its rights are there
// from the start, so nobody can open it in between.
func createPrivate(path string, mode os.FileMode) (*os.File, error) {
	if onServer(path) {
		return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, mode)
	}
	sd, err := descriptor(false, mode&0o004 != 0)
	if err != nil {
		return nil, err
	}
	defer syscall.LocalFree(sd) //nolint:errcheck // nothing to do about it
	h, err := syscall.CreateFile(utf16(longPath(path)), syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, attributes(sd), syscall.CREATE_NEW, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// longPath is path in the form that has no limit of 260 characters.
func longPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil || len(abs) < 240 || strings.HasPrefix(abs, `\\`) {
		return path
	}
	return `\\?\` + abs
}

// Exposed says who else can change path, or, unless it is public, read it:
// everybody, or accounts that were let in by name. It returns nothing for a
// file on a share or on a drive without rights.
func Exposed(path string, public bool) (everybody, named string, err error) {
	mask := uint32(canWrite)
	if !public {
		mask |= canRead
	}
	if st, err := os.Stat(path); err != nil {
		return "", "", err
	} else if st.IsDir() {
		mask = canWrite | deleteChild // who may list it does not matter
	}
	if NoRights(path) {
		return "", "", nil
	}
	a, err := lookAt(path, mask)
	if err != nil || a.remote {
		return "", "", err
	}
	return accountNames(a.broad), accountNames(a.named), nil
}

// Mine reports whether path belongs to the account that runs this program.
func Mine(path string) bool {
	self, err := me()
	if err != nil {
		return false
	}
	a, err := lookAt(path, 0)
	return err == nil && a.owner == self
}

// Close takes the rights of all others to path away. Folders pass them on to
// what is in them.
func Close(path string, public bool) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	self, err := me()
	if err != nil {
		return err
	}
	a, err := lookAt(path, 0)
	if err != nil {
		return err
	}
	sd, err := descriptor(st.IsDir(), public)
	if err != nil {
		return err
	}
	defer syscall.LocalFree(sd) //nolint:errcheck // nothing to do about it
	var list *acl
	var there, byDefault uint32
	//nolint:gosec // the call needs the addresses
	if ok, _, err := procGetDACL.Call(uintptr(sd), uintptr(unsafe.Pointer(&there)), uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&byDefault))); ok == 0 || there == 0 {
		return fmt.Errorf("making an access list: %w", err)
	}
	what := uintptr(0x4 | 0x80000000) // the list, and that nothing is inherited into it
	var owner *syscall.SID
	if !trusted(a.owner, self) {
		if owner, err = syscall.StringToSid(self); err != nil {
			return err
		}
		what |= 0x1
	}
	//nolint:gosec // the call needs the addresses
	if e, _, _ := procSetNamedSecurityInfo.Call(uintptr(unsafe.Pointer(utf16(longPath(path)))), 1, what,
		uintptr(unsafe.Pointer(owner)), 0, uintptr(unsafe.Pointer(list)), 0); e != 0 {
		return &os.PathError{Op: "change the rights of", Path: path, Err: syscall.Errno(e)}
	}
	return nil
}

// errNoRights is why nothing new is made on such a drive.
var errNoRights = errors.New("this drive keeps no file rights (FAT32 or exFAT), so every user of this PC could read KryptCode's keys there; choose a folder on an NTFS drive, best in your user folder")

// CanProtect returns an error if files in dir cannot be kept from others.
func CanProtect(dir string) error {
	if NoRights(dir) {
		return fmt.Errorf("%s: %w", dir, errNoRights)
	}
	return nil
}
