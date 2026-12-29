// scan ROOT MS: opens each new or renamed file below ROOT as a scanner or an indexer without FILE_SHARE_DELETE does, reads it and keeps it open for MS milliseconds.
using System; using System.IO; using System.Threading;
class Scan {
  static int ms;
  static void Look(string p) {
    ThreadPool.QueueUserWorkItem(_ => {
      try { using (var f = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)) { f.ReadByte(); Interlocked.Increment(ref n); Thread.Sleep(ms); } } catch {}
    });
  }
  static int n;
  static void Main(string[] a) {
    ms = int.Parse(a[1]); ThreadPool.SetMinThreads(64, 64);
    var w = new FileSystemWatcher(a[0]) { IncludeSubdirectories = true, InternalBufferSize = 65536, NotifyFilter = NotifyFilters.FileName };
    if (a.Length < 3) w.Created += (s, e) => Look(e.FullPath); w.Renamed += (s, e) => Look(e.FullPath);
    w.EnableRaisingEvents = true; Console.WriteLine("ready"); Console.In.ReadLine(); Console.WriteLine("opened " + n);
  }
}
