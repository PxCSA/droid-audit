from lxml import etree

from droidaudit.manifest import parse_manifest_root

MANIFEST = """
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <permission android:name="com.example.CUSTOM" android:protectionLevel="normal"/>
  <application android:debuggable="true" android:allowBackup="true"
               android:usesCleartextTraffic="true">
    <activity android:name=".Main" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <activity android:name=".Hidden" android:exported="false"/>
    <service android:name=".Svc"/>
    <receiver android:name=".Rcv">
      <intent-filter><action android:name="com.example.EVENT"/></intent-filter>
    </receiver>
    <provider android:name=".Prov" android:authorities="com.example.prov"
              android:exported="true" android:grantUriPermissions="true"/>
  </application>
</manifest>
"""


def _info():
    return parse_manifest_root(etree.fromstring(MANIFEST.encode()))


def _by_name():
    return {c.name: c for c in _info().components}


def test_flags_and_sdk():
    i = _info()
    assert i.package == "com.example.app"
    assert i.debuggable is True
    assert i.allow_backup is True
    assert i.uses_cleartext_traffic is True
    assert (i.min_sdk, i.target_sdk) == (21, 33)


def test_permissions():
    i = _info()
    assert i.permissions == ["android.permission.INTERNET"]
    assert i.custom_permissions[0].name == "com.example.CUSTOM"
    assert i.custom_permissions[0].protection_level == "normal"


def test_components_and_exported():
    i = _info()
    assert len(i.components) == 5
    exported = sorted(c.name for c in i.exported_components())
    assert exported == [
        "com.example.app.Main",
        "com.example.app.Prov",
        "com.example.app.Rcv",
    ]


def test_implicit_export():
    c = _by_name()
    assert c["com.example.app.Rcv"].exported_implicitly is True
    assert c["com.example.app.Main"].exported_implicitly is False
    assert c["com.example.app.Svc"].exported is False
    assert c["com.example.app.Hidden"].exported is False


def test_provider_and_intent_filter():
    c = _by_name()
    prov = c["com.example.app.Prov"]
    assert prov.authorities == "com.example.prov"
    assert prov.grant_uri_permissions is True
    main = c["com.example.app.Main"]
    assert "android.intent.action.MAIN" in main.intent_filters[0].actions