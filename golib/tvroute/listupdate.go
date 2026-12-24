package tvroute

import "github.com/legogit007/tv-router/golib/internal/listbundle"

// Signed blocklist updates (internal/listbundle).
// Exported here because gomobile binds this package.

// InstallListBundle checks the signed bundle at bundlePath against
// publicKey (base64 Ed25519) and installs it into dir/updated if it brings
// at least one list newer than the one in use and none older. dir is the
// folder holding the APK's copies of the lists. It returns the lists that
// became newer, one "name version" per line. On any error nothing in dir
// changes.
func InstallListBundle(bundlePath, publicKey, dir string) (summary string, err error) {
	defer recoverTo(&err)
	pub, err := listbundle.ParsePublicKey(publicKey)
	if err != nil {
		return "", err
	}
	return listbundle.Install(bundlePath, pub, dir)
}

// OwnListsURL is where the TV downloads the signed bundle with TV Router's
// own lists.
func OwnListsURL() string { return listbundle.OwnURL }

// InstallFetchedBundle is InstallListBundle for a bundle downloaded from
// OwnListsURL: "" and no error when nothing in it is newer.
func InstallFetchedBundle(bundlePath, publicKey, dir string) (summary string, err error) {
	defer recoverTo(&err)
	pub, err := listbundle.ParsePublicKey(publicKey)
	if err != nil {
		return "", err
	}
	return listbundle.InstallFetched(bundlePath, pub, dir)
}

// ListPath returns the copy of list name to load: the installed update when
// it is newer than the APK's copy in dir, else the APK's copy.
func ListPath(dir, name string) string { return listbundle.FilePath(dir, name) }

// ListInUseVersion returns the version of the copy ListPath picks ("" if
// none).
func ListInUseVersion(dir, name string) string { return listbundle.InUseVersion(dir, name) }

// CompareListVersions compares two list versions: -1, 0 or 1.
func CompareListVersions(a, b string) int { return listbundle.CompareVersions(a, b) }

// ListSourceURL is where the TV downloads HaGeZi list name from ("" for a
// list that comes only signed, in the bundle at OwnListsURL).
func ListSourceURL(name string) string { return listbundle.Sources[name] }

// InstallDownloadedLists checks HaGeZi's three lists, downloaded into srcDir
// under their own names, and installs those newer than the ones in use into
// dir/updated (internal/listbundle InstallDownloaded). Returns the lists that
// became newer, one "name version" per line; "" when none was. On any error
// nothing in dir changes.
func InstallDownloadedLists(srcDir, dir string) (summary string, err error) {
	defer recoverTo(&err)
	return listbundle.InstallDownloaded(srcDir, dir)
}
