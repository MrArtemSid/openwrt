from pathlib import Path
import subprocess as sp,tempfile
p=Path('online42/linux-6.12.112/drivers/net/ethernet/mediatek/mtk_ppe_debugfs.c').read_text()
assert '"6rd_trial"' not in p,'unsafe PPE3 writer exposed'
assert 'debugfs_create_file("online42", 0400' in p
body=p[p.index('struct online42_stats {'):p.index('static int online42_show')]
with tempfile.TemporaryDirectory() as d:
 exe=Path(d)/'test'
 sp.run(['cc','-Wall','-Werror','-x','c','-','-o',exe],input='''#include <assert.h>
#include <stdint.h>
typedef uint32_t u32;
#define FIELD_GET(m,v) (((v)&(m))>>__builtin_ctz(m))
#define GENMASK(a,b) ((~0u>>(31-(a)))&(~0u<<(b)))
#define MTK_FOE_IB1_STATE GENMASK(29,28)
#define MTK_FOE_IB1_PACKET_TYPE_V2 GENMASK(27,23)
#define MTK_FOE_STATE_BIND 2
#define MTK_FOE_STATE_UNBIND 1
#define MTK_PPE_PKT_TYPE_IPV6_ROUTE_5T 5
#define MTK_PPE_PKT_TYPE_IPV6_6RD 7
'''+body+'''
int main(void){struct online42_stats s={0};
for(u32 state=0;state<4;state++)for(u32 type=0;type<32;type++)for(u32 sp=0;sp<16;sp++){
 u32 w=(state<<28)|(type<<23)|(sp<<8); online42_count(&s,w,w); online42_count(&s,w,w^1);}
assert(s.changed==2048);for(int i=0;i<4;i++)assert(s.state[i]==512);
for(int i=0;i<16;i++)for(int j=0;j<2;j++)for(int k=0;k<2;k++)assert(s.sp[j][k][i]==1);}
''',text=True,check=True)
 sp.run([exe],check=True)
print('PASS all states/types/SP, changing reads, no trial registration')
