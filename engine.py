import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
if __package__:
    from .core import Engine, Worker, Cluster, LabError, integer
else:
    from core import Engine, Worker, Cluster, LabError, integer


def b64(raw):return base64.b64encode(raw).decode()
def un64(value):return base64.b64decode(value,validate=True)
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
def seal(key,payload,aad):
    enc=hmac.digest(key,b'encryption','sha256');mac=hmac.digest(key,b'authentication','sha256')
    iv=os.urandom(16);pad=padding.PKCS7(128).padder();raw=canonical(payload);padded=pad.update(raw)+pad.finalize()
    cipher=Cipher(algorithms.AES(enc),modes.CBC(iv)).encryptor()
    packet=dict(iv=b64(iv),ciphertext=b64(cipher.update(padded)+cipher.finalize()),aad=aad)
    packet['mac']=hmac.new(mac,canonical(packet),hashlib.sha256).hexdigest();return packet

def open_packet(key,packet,aad):
    try:
        unsigned={k:packet[k] for k in ['iv','ciphertext','aad']}
        expected=hmac.new(hmac.digest(key,b'authentication','sha256'),canonical(unsigned),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected,packet['mac']) or packet['aad']!=aad:raise LabError('HMAC không hợp lệ; chặn trước khi giải mã.')
        decrypt=Cipher(algorithms.AES(hmac.digest(key,b'encryption','sha256')) ,modes.CBC(un64(packet['iv']))).decryptor()
        padded=decrypt.update(un64(packet['ciphertext']))+decrypt.finalize();pad=padding.PKCS7(128).unpadder()
        return json.loads(pad.update(padded)+pad.finalize())
    except LabError:raise
    except Exception as exc:raise LabError('Gói mã hóa không hợp lệ.') from exc


class SecureWorker(Worker):
    def __init__(self,*args,keys=None,**kwargs):
        super().__init__(*args,**kwargs);self.keys={k:un64(v) for k,v in keys.items()};self.sessions={};self.session=None;self.last_packet=None;self.seq=0;self.balance=1000;self.rejections=0
    def state(self):
        return dict(role=self.actor,session_id=self.session['sid'] if self.session else None,authenticated=bool(self.session and self.session.get('ready')),sessions=[dict(sid=sid,authenticated=s.get('ready',False),last_sequence=s.get('seq',0),expires=s['expires']) for sid,s in self.sessions.items()],balance=self.balance if self.actor=='SERVER' else None,rejected=self.rejections,last_packet=self.last_packet)
    def handle(self,op,data):
        with self.lock:return self.handle_locked(op,data)
    def handle_locked(self,op,data):
        if self.actor=='KDC' and op=='TICKET':
            if data.get('client')!='Alice' or data.get('server')!='Bob':raise LabError('Danh tính không hợp lệ.')
            key=os.urandom(32);sid=secrets.token_hex(8);expires=time.time()+300
            ticket=seal(self.keys['Bob'],dict(client='Alice',key=b64(key),sid=sid,expires=expires),'ticket:Bob')
            self.event('ISSUE','KDC cấp session key và ticket; không gửi khóa rõ trên mạng',sid=sid)
            return seal(self.keys['Alice'],dict(nonce=data['nonce'],server='Bob',key=b64(key),sid=sid,expires=expires,ticket=ticket),'reply:Alice')
        if self.actor=='SERVER' and op=='AUTH':
            ticket=open_packet(self.keys['Bob'],data['ticket'],'ticket:Bob')
            if ticket['expires']<time.time():raise LabError('Ticket hết hạn.')
            if ticket['sid'] in self.sessions:raise LabError('Ticket đã sử dụng; không tái lập phiên cũ.')
            challenge=secrets.randbits(96);key=un64(ticket['key'])
            self.sessions[ticket['sid']]=dict(key=key,challenge=challenge,expires=ticket['expires'],ready=False,nonces=set(),seq=0)
            self.event('CHALLENGE','Server gửi thử thách Nb',sid=ticket['sid'])
            return seal(key,dict(nonce=challenge,sid=ticket['sid']),'challenge')
        if self.actor=='SERVER' and op=='PROVE':
            session=self.sessions.get(data['sid'])
            if not session or session['expires']<time.time():raise LabError('Phiên không tồn tại hoặc hết hạn.')
            answer=open_packet(session['key'],data['packet'],'proof')
            if session['ready'] or answer.get('nonce')!=session['challenge']-1 or answer.get('sid')!=data['sid']:raise LabError('Sai thử thách Nb−1.')
            session['ready']=True;self.event('AUTHENTICATED','Đã kiểm tra Nb−1; cho phép RPC',sid=data['sid'])
            return dict(authenticated=True)
        if self.actor=='SERVER' and op=='RPC':
            try:
                session=self.sessions.get(data['sid'])
                if not session or not session['ready'] or session['expires']<time.time():raise LabError('Phiên chưa xác thực hoặc hết hạn.')
                payload=open_packet(session['key'],data['packet'],'rpc:'+data['sid'])
                if payload['nonce'] in session['nonces'] or payload['seq']<=session['seq']:raise LabError('Replay: nonce/sequence đã được sử dụng.')
                amount=integer(payload,'amount',low=-1000,high=1000)
                session['nonces'].add(payload['nonce']);session['seq']=payload['seq'];self.balance+=amount
                self.event('RPC_ACCEPT',f'RPC hợp lệ, số dư = {self.balance}',seq=payload['seq'])
                return seal(session['key'],dict(balance=self.balance,seq=payload['seq']),'response:'+data['sid'])
            except LabError as exc:
                self.rejections+=1;self.event('REJECT',str(exc));raise
        if self.actor=='CLIENT' and op=='HANDSHAKE':
            nonce=secrets.token_hex(16)
            encrypted=self.call('KDC','TICKET',client='Alice',server='Bob',nonce=nonce)
            result=open_packet(self.keys['Alice'],encrypted,'reply:Alice')
            if result['nonce']!=nonce or result['server']!='Bob':raise LabError('KDC nonce/danh tính không khớp.')
            key=un64(result['key']);challenge=self.call('SERVER','AUTH',ticket=result['ticket']);opened=open_packet(key,challenge,'challenge')
            if opened['sid']!=result['sid']:raise LabError('Sai session ID.')
            proof=seal(key,dict(nonce=opened['nonce']-1,sid=result['sid']),'proof')
            self.call('SERVER','PROVE',sid=result['sid'],packet=proof)
            self.session=dict(sid=result['sid'],key=key,expires=result['expires'],ready=True);self.seq=0;self.last_packet=None
            self.event('AUTHENTICATED','Hoàn tất 5 bước Needham–Schroeder',sid=result['sid'])
            return dict(message='Đã kiểm tra Na và Nb−1; phiên sẵn sàng.',sid=result['sid'],steps=['A → KDC: A, B, Na','KDC → A: {Na, B, Kab, ticket}Ka','A → B: {Kab, A}Kb','B → A: {Nb}Kab','A → B: {Nb−1}Kab'])
        if self.actor=='CLIENT' and op in ['CALL','REPLAY','TAMPER']:
            if not self.session:raise LabError('Cần bắt tay trước.')
            session=self.session
            if op=='CALL':
                self.seq+=1;packet=seal(session['key'],dict(amount=data['amount'],nonce=secrets.token_hex(16),seq=self.seq),'rpc:'+session['sid']);self.last_packet=packet
            else:
                if not self.last_packet:raise LabError('Cần gửi một RPC trước.')
                packet=dict(self.last_packet)
                if op=='TAMPER':
                    raw=bytearray(un64(packet['ciphertext']));raw[0]^=1;packet['ciphertext']=b64(raw)
            try:
                reply=self.call('SERVER','RPC',sid=session['sid'],packet=packet)
                result=open_packet(session['key'],reply,'response:'+session['sid'])
                self.event('RPC_REPLY',f"Server trả số dư {result['balance']}");return dict(accepted=True,**result)
            except LabError as exc:
                if op=='CALL':raise
                self.event('ATTACK_BLOCKED',str(exc));return dict(rejected=True,reason=str(exc),packet=packet)
        raise LabError('Operation không hợp lệ.')


class Lab(Engine):
    config=dict(number=9,title='Secure RPC · Needham–Schroeder',subtitle='KDC · Client · Server · AES-CBC + HMAC-SHA256',port=5109,
        scenarios=[['demo_auth','01 · Bắt tay & gửi RPC'],['demo_replay','02 · Chặn replay'],['demo_tamper','03 · Chặn sửa gói tin']],
        fields=[dict(name='amount',label='Thay đổi số dư',type='number',value=100,min=-1000,max=1000)],
        actions=[['start','Khởi động'],['handshake','Bắt tay'],['call','Gửi RPC'],['replay','Phát lại gói'],['tamper','Sửa ciphertext'],['reset','Reset']],
        note='Ba tiến trình TCP riêng. HMAC được kiểm tra trước giải mã; nonce và sequence ngăn thực thi RPC trùng. Khóa bí mật không xuất hiện trên dashboard.')
    def __init__(self):super().__init__();self.reset()
    def reset(self):
        self.close();a=b64(os.urandom(32));b=b64(os.urandom(32));self.cluster=Cluster(SecureWorker,['KDC','CLIENT','SERVER'],kwargs={'KDC':{'keys':{'Alice':a,'Bob':b}},'CLIENT':{'keys':{'Alice':a}},'SERVER':{'keys':{'Bob':b}}});self.events.clear();self.links=[]
    def action(self,action,data):
        if action=='reset':self.reset();return dict(message='Đã xóa phiên và tạo khóa dài hạn mới trong RAM.')
        if action=='start':self.cluster.start_all();return dict(message='3 socket process đã sẵn sàng.')
        if action.startswith('demo_'):
            self.reset();self.cluster.start_all();auth=self.cluster.call('CLIENT','HANDSHAKE');reply=self.cluster.call('CLIENT','CALL',amount=100)
            self.links=[dict(source='CLIENT',target='KDC',label='Na / ticket'),dict(source='CLIENT',target='SERVER',label='ticket / Nb / RPC')]
            if action=='demo_auth':return dict(handshake=auth,rpc=reply)
            if action in ['demo_replay','demo_tamper']:return self.cluster.call('CLIENT','REPLAY' if action=='demo_replay' else 'TAMPER')
            raise LabError('Tình huống không hợp lệ.')
        if action=='handshake':return self.cluster.call('CLIENT','HANDSHAKE')
        if action=='call':return self.cluster.call('CLIENT','CALL',amount=integer(data,'amount',100,low=-1000,high=1000))
        if action in ['replay','tamper']:return self.cluster.call('CLIENT',action.upper())
        raise LabError('Thao tác không hợp lệ.')
