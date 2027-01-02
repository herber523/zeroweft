package id.zeroweft.app;
import android.content.Context; import android.graphics.*; import android.view.*;
import java.util.List;
public class MeshView extends View {
  public List<Peer> peers; public int selected=-1; public boolean connected=true;
  public interface OnSelect{ void onSelect(int i); } public OnSelect listener;
  long t0=System.currentTimeMillis();
  public MeshView(Context c){ super(c); }
  float px(Peer p){ return p.x*getWidth(); } float py(Peer p){ return p.y*getHeight(); }
  protected void onDraw(Canvas cv){
    super.onDraw(cv); if(peers==null||peers.isEmpty()) return;
    Peer self=peers.get(0); float sx=px(self), sy=py(self);
    Paint line=new Paint(Paint.ANTI_ALIAS_FLAG); line.setStrokeWidth(3);
    Paint dot=new Paint(Paint.ANTI_ALIAS_FLAG);
    Paint txt=new Paint(Paint.ANTI_ALIAS_FLAG); txt.setTextAlign(Paint.Align.CENTER); txt.setTextSize(30);
    float phase=((System.currentTimeMillis()-t0)%2000)/2000f;
    for(int i=1;i<peers.size();i++){ Peer p=peers.get(i); float x=px(p),y=py(p);
      boolean off=p.path.equals("offline")||!connected;
      if(p.path.equals("relay")||p.path.equals("offline")){ line.setColor(Color.parseColor("#7C8DB0"));
        line.setPathEffect(new DashPathEffect(new float[]{12,12},0)); }
      else { line.setColor(Color.parseColor(off?"#22304D":"#2563EB")); line.setPathEffect(null); }
      line.setAlpha(off?90:200); cv.drawLine(sx,sy,x,y,line);
      // packet dot flowing self->peer, speed mapped to rate later
      if(!off){ float f=(phase+i*0.23f)%1f; dot.setColor(Color.parseColor("#93C5FD"));
        cv.drawCircle(sx+(x-sx)*f, sy+(y-sy)*f, 7, dot); }
      // node glow + core
      if(!off){ dot.setColor(Color.parseColor("#2563EB")); dot.setAlpha(70);
        cv.drawCircle(x,y,34,dot); }
      dot.setAlpha(255); dot.setColor(Color.parseColor(off?"#33415E":"#3B82F6"));
      cv.drawCircle(x,y,i==selected?22:17,dot);
      if(i==selected){ dot.setStyle(Paint.Style.STROKE); dot.setStrokeWidth(4);
        dot.setColor(Color.WHITE); cv.drawCircle(x,y,30,dot); dot.setStyle(Paint.Style.FILL); }
      txt.setColor(Color.parseColor(off?"#5B6B8C":"#C7D2E8"));
      cv.drawText(p.name+(off?" · 離線":p.path.equals("relay")?" · relay":""), x, y-44, txt);
    }
    // self node
    dot.setColor(Color.parseColor("#2563EB")); dot.setAlpha(80); cv.drawCircle(sx,sy,48,dot);
    dot.setAlpha(255); dot.setColor(Color.parseColor("#60A5FA")); cv.drawCircle(sx,sy,27,dot);
    dot.setColor(Color.WHITE); cv.drawCircle(sx,sy,12,dot);
    txt.setColor(Color.WHITE); txt.setTypeface(Typeface.DEFAULT_BOLD);
    cv.drawText("這台手機", sx, sy+78, txt);
    if(connected) postInvalidateDelayed(50);
  }
  public boolean onTouchEvent(MotionEvent e){
    if(e.getAction()!=MotionEvent.ACTION_DOWN||peers==null) return super.onTouchEvent(e);
    float ex=e.getX(), ey=e.getY(); int best=-1; double bd=90;
    for(int i=0;i<peers.size();i++){ double d=Math.hypot(px(peers.get(i))-ex,py(peers.get(i))-ey);
      if(d<bd){bd=d;best=i;} }
    selected=best; invalidate();
    if(listener!=null) listener.onSelect(best);
    return true;
  }
}
