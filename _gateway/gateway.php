<?php
declare(strict_types=1);
const L5R_ORIGIN = 'https://l5r-chroniques.ygora.net';
const L5R_UPSTREAM = 'https://l5r-chroniques-lahoudie.lahoudie-eric.chatgpt.site';

function l5r_return_path(?string $value): string {
    if (!$value || $value[0] !== '/' || str_starts_with($value, '//') || preg_match('/[\r\n\\\\]/', $value)) return '/';
    $path = parse_url($value, PHP_URL_PATH);
    if (!is_string($path) || preg_match('~^/(signin-with-chatgpt|signout-with-chatgpt|callback|auth/callback|api/ovh)(/|$)~', $path)) return '/';
    return $value;
}
function l5r_fail(int $status, string $message): never {
    http_response_code($status);
    header('Content-Type: text/plain; charset=utf-8');
    header('Cache-Control: private, no-store');
    echo $message;
    exit;
}
function l5r_session(bool $create, bool $secure): void {
    session_name('__Host-l5r_session');
    ini_set('session.use_strict_mode', '1');
    session_set_cookie_params(['lifetime'=>28800,'path'=>'/','secure'=>$secure,'httponly'=>true,'samesite'=>'Lax']);
    if ($create || isset($_COOKIE[session_name()])) {
        if (!session_start()) l5r_fail(503, 'Connexion momentanément indisponible.');
    }
}
function l5r_exchange(string $upstream, string $code, string $verifier): ?string {
    $curl = curl_init($upstream . '/api/ovh/session');
    curl_setopt_array($curl, [
        CURLOPT_POST=>true, CURLOPT_POSTFIELDS=>json_encode(['code'=>$code,'verifier'=>$verifier]),
        CURLOPT_HTTPHEADER=>['Content-Type: application/json'], CURLOPT_RETURNTRANSFER=>true,
        CURLOPT_FOLLOWLOCATION=>false, CURLOPT_CONNECTTIMEOUT=>10, CURLOPT_TIMEOUT=>25,
        CURLOPT_SSL_VERIFYPEER=>true, CURLOPT_SSL_VERIFYHOST=>2,
    ]);
    $body = curl_exec($curl);
    $status = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
    unset($curl);
    if ($status !== 200 || !is_string($body) || strlen($body)>10000) return null;
    $result=json_decode($body,true);
    return is_array($result) && is_string($result['token']??null) && strlen($result['token'])<=6000 ? $result['token'] : null;
}
function l5r_gateway_main(string $origin=L5R_ORIGIN, string $upstream=L5R_UPSTREAM): void {
    ini_set('display_errors', '0');
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    $target = $_SERVER['REQUEST_URI'] ?? '/';
    $path = parse_url($target, PHP_URL_PATH);
    $secure = str_starts_with($origin, 'https://');
    if (!in_array($method,['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS'],true)) l5r_fail(405,'Méthode indisponible.');
    if (!is_string($path) || !str_starts_with($target,'/') || str_starts_with($target,'//') || preg_match('/[\x00-\x20\\\\]/',$target)) l5r_fail(400,'Adresse invalide.');
    if (!in_array($method,['GET','HEAD','OPTIONS'],true) && ($_SERVER['HTTP_ORIGIN']??'')!==$origin) l5r_fail(403,'Origine invalide.');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('X-Content-Type-Options: nosniff');

    if ($path==='/signin-with-chatgpt') {
        l5r_session(true,$secure);
        $_SESSION['state']=bin2hex(random_bytes(32));
        $_SESSION['verifier']=bin2hex(random_bytes(32));
        $_SESSION['started']=time();
        $_SESSION['return_to']=l5r_return_path($_GET['return_to']??null);
        $challenge=rtrim(strtr(base64_encode(hash('sha256',$_SESSION['verifier'],true)),'+/','-_'),'=');
        $location=$upstream.'/api/ovh/login?'.http_build_query(['state'=>$_SESSION['state'],'challenge'=>$challenge]);
        session_write_close();
        header('Cache-Control: private, no-store');
        header('Referrer-Policy: no-referrer');
        header('Location: '.$location,true,302);
        return;
    }
    if ($path==='/auth/callback') {
        l5r_session(false,$secure);
        $state=$_GET['state']??''; $code=$_GET['code']??'';
        if (session_status()!==PHP_SESSION_ACTIVE || !is_string($state) || !is_string($code)
            || !isset($_SESSION['state'],$_SESSION['verifier'],$_SESSION['started'])
            || time()-(int)$_SESSION['started']>300 || !hash_equals($_SESSION['state'],$state)
            || !preg_match('/^[a-f0-9-]{72}$/',$code)) l5r_fail(400,'Connexion expirée. Relance la connexion depuis le site.');
        $token=l5r_exchange($upstream,$code,$_SESSION['verifier']);
        if (!$token) l5r_fail(401,'Connexion expirée. Relance la connexion depuis le site.');
        $return=l5r_return_path($_SESSION['return_to']??null);
        $_SESSION=[];
        session_regenerate_id(true);
        $_SESSION['identity']=$token;
        session_write_close();
        header('Cache-Control: private, no-store');
        header('Referrer-Policy: no-referrer');
        header('Location: '.$origin.$return,true,303);
        return;
    }
    if ($path==='/signout-with-chatgpt') {
        l5r_session(false,$secure);
        if(session_status()===PHP_SESSION_ACTIVE) {$_SESSION=[];session_destroy();}
        setcookie('__Host-l5r_session','',['expires'=>1,'path'=>'/','secure'=>$secure,'httponly'=>true,'samesite'=>'Lax']);
        $return='/api/ovh/return?'.http_build_query(['to'=>l5r_return_path($_GET['return_to']??null)]);
        header('Cache-Control: private, no-store');
        header('Location: '.$upstream.'/signout-with-chatgpt?'.http_build_query(['return_to'=>$return]),true,302);
        return;
    }
    l5r_session(false,$secure);
    $identity=$_SESSION['identity']??null;
    if(session_status()===PHP_SESSION_ACTIVE) session_write_close();
    $body='';
    if(!in_array($method,['GET','HEAD'],true)) {
        if((int)($_SERVER['CONTENT_LENGTH']??0)>16*1024*1024) l5r_fail(413,'Envoi trop volumineux.');
        $body=file_get_contents('php://input',false,null,0,16*1024*1024+1);
        if(!is_string($body)||strlen($body)>16*1024*1024) l5r_fail(413,'Envoi trop volumineux.');
    }
    $headers=['Accept-Encoding: identity'];
    foreach(['HTTP_ACCEPT'=>'Accept','CONTENT_TYPE'=>'Content-Type','HTTP_RANGE'=>'Range','HTTP_IF_NONE_MATCH'=>'If-None-Match','HTTP_IF_MODIFIED_SINCE'=>'If-Modified-Since',
        'HTTP_RSC'=>'RSC','HTTP_NEXT_ROUTER_STATE_TREE'=>'Next-Router-State-Tree','HTTP_NEXT_ROUTER_PREFETCH'=>'Next-Router-Prefetch','HTTP_NEXT_URL'=>'Next-Url'] as $server=>$name) {
        if(isset($_SERVER[$server])&&!preg_match('/[\r\n]/',$_SERVER[$server])) $headers[]=$name.': '.$_SERVER[$server];
    }
    if(isset($_SERVER['HTTP_ORIGIN']) && $_SERVER['HTTP_ORIGIN']===$origin) $headers[]='Origin: '.$upstream;
    if(isset($_COOKIE['l5r_mj']) && is_string($_COOKIE['l5r_mj']) && preg_match('/^[A-Za-z0-9_.-]{1,512}$/',$_COOKIE['l5r_mj'])) $headers[]='Cookie: l5r_mj='.$_COOKIE['l5r_mj'];
    if(is_string($identity)) $headers[]='X-L5R-OVH-Session: '.$identity;
    $curl=curl_init($upstream.$target);
    $received=false;
    curl_setopt_array($curl,[
        CURLOPT_CUSTOMREQUEST=>$method, CURLOPT_HTTPHEADER=>$headers, CURLOPT_FOLLOWLOCATION=>false,
        CURLOPT_CONNECTTIMEOUT=>10, CURLOPT_TIMEOUT=>120, CURLOPT_SSL_VERIFYPEER=>true, CURLOPT_SSL_VERIFYHOST=>2,
        CURLOPT_NOBODY=>$method==='HEAD',
        CURLOPT_HEADERFUNCTION=>function($handle,string $line) use($origin,$upstream,&$received): int {
            if(preg_match('~^HTTP/\S+\s+(\d{3})~',$line,$match)) {
                $status=(int)$match[1];if($status>=200){http_response_code($status);$received=true;}
                return strlen($line);
            }
            $colon=strpos($line,':');if($colon===false)return strlen($line);
            $name=strtolower(substr($line,0,$colon));$value=trim(substr($line,$colon+1));
            if($name==='location') {
                if(str_starts_with($value,$upstream.'/'))$value=$origin.substr($value,strlen($upstream));
                header('Location: '.$value,true);
            } elseif($name==='set-cookie') {
                // Forward only the existing, host-only MJ cookie; never upstream auth cookies.
                if(str_starts_with($value,'l5r_mj=') && stripos($value,'Domain=')===false)header('Set-Cookie: '.$value,false);
            } elseif(in_array($name,['content-type','cache-control','etag','last-modified','content-range','accept-ranges','vary','content-disposition'],true)) {
                header(substr($line,0,$colon).': '.$value,true);
            }
            return strlen($line);
        },
        CURLOPT_WRITEFUNCTION=>function($handle,string $chunk):int {echo $chunk;return strlen($chunk);},
    ]);
    if(!in_array($method,['GET','HEAD'],true))curl_setopt($curl,CURLOPT_POSTFIELDS,$body);
    $ok=curl_exec($curl);unset($curl);
    if($ok===false && !$received)l5r_fail(502,'Le site est momentanément indisponible. Réessaie dans un instant.');
}
