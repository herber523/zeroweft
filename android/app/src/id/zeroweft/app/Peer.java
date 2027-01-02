package id.zeroweft.app;
// Data model ready for real telemetry: fill from core status callback later.
public class Peer {
  public String name, ip, path; // path: direct | relay | offline | self
  public double downMbps, upMbps; public int latencyMs; public long totalBytes;
  public float x, y; // layout position 0..1
  public Peer(String n,String ip,String p,double d,double u,int lat,float x,float y){
    name=n;this.ip=ip;path=p;downMbps=d;upMbps=u;latencyMs=lat;this.x=x;this.y=y; }
}
